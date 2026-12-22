# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Run one vector against the real Python client and judge what happened.

The client's public entry points (``discover()`` and ``AgentClient.invoke()``)
run unmodified. Only the edges of the process are replaced:

- DNS goes to a loopback server through the public ``nameservers=`` option.
- Host names resolve from the vector's A records, so the SSRF guard and its
  address pinning stay active and see public addresses.
- A TCP connection to one of those addresses lands on the matching loopback
  TLS server. Any other destination is refused and logged.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import dns.exception
import dns.resolver
import pytest

from dns_aid.core.discoverer import discover
from dns_aid.core.models import DNS_AID_KEY_MAP, AgentRecord
from dns_aid.sdk import AgentClient, SDKConfig

from ._dns import DnsServer, HarnessError, Zone
from ._tls import CertificateAuthority, HttpsServer, Request
from ._vectors import Case

_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")


@dataclass
class Observation:
    """Everything a caller, or the network, could see from one run."""

    agents: list[AgentRecord] = field(default_factory=list)
    error: Exception | None = None
    result: dict[str, Any] = field(default_factory=dict)
    invoked: list[bool] = field(default_factory=list)
    queries: list[tuple[str, str]] = field(default_factory=list)
    dialled: list[str] = field(default_factory=list)
    requests: dict[str, list[Request]] = field(default_factory=dict)

    @property
    def snapshot(self) -> tuple[str, dict[str, Any]]:
        """The caller-visible outcome, for comparing two runs."""
        return type(self.error).__name__, self.result


def wire_keys() -> dict[str, str]:
    """SvcParamKey numbers this client uses, by symbolic name."""
    return dict(DNS_AID_KEY_MAP)


def missing_keys(case: Case) -> list[str]:
    """Keys the vector needs that this client has no code point for."""
    return [k for k in case.vector.get("requires_keys", []) if k not in DNS_AID_KEY_MAP]


def _encode(record: dict[str, Any]) -> dict[str, Any]:
    """Expand ``agent_protocol`` into the carrier this client reads."""
    if "agent_protocol" not in record:
        return record
    protocol = record["agent_protocol"]
    carrier: dict[str, Any] = (
        {"alpn": ["h2"], "proto": protocol} if "proto" in DNS_AID_KEY_MAP else {"alpn": [protocol]}
    )
    return {**record, "params": {**carrier, **record.get("params", {})}}


@dataclass
class Bench:
    """The loopback network for one vector."""

    case: Case
    monkeypatch: pytest.MonkeyPatch
    trusted: CertificateAuthority
    untrusted: CertificateAuthority

    async def baseline(self, seen: Observation) -> Observation | None:
        """The run a resolution failure must be told apart from, if the vector forces one.

        An empty result is compared with an empty zone, where nothing exists
        at all. A result with agents (one lookup of several failed, or a
        fallback was used) is compared with the same zone minus the failures.
        """
        if not self.case.outcomes():
            return None
        return await self.run(with_records=bool(seen.agents), with_outcomes=False)

    async def run(self, *, with_records: bool = True, with_outcomes: bool = True) -> Observation:
        """Run the vector's operation once."""
        vector = self.case.vector
        outcomes = self.case.outcomes() if with_outcomes else []
        zone = Zone.build(
            [_encode(r) for r in self.case.records()] if with_records else [],
            outcomes,
            keys=wire_keys(),
            authenticated=vector["dns"].get("authenticated", False),
        )
        dns_server = DnsServer(zone)
        hosts = {h["address"]: self._host(h) for h in vector.get("hosts", [])}
        doh = HttpsServer(
            [((), self.trusted.issue(["resolver.test"], address="127.0.0.1"))],
            respond=dns_server.answer,
        )
        seen = Observation()
        escapes: list[str] = []
        with self.monkeypatch.context() as patch:
            self._isolate_environment(patch)
            self._route_hosts(patch, zone, hosts, seen, own_ports=lambda: {doh.port})
            self._guard_resolver(
                patch, escapes, short=any(o["result"] == "TIMEOUT" for o in outcomes)
            )
            try:
                await dns_server.start()
                for server in (doh, *hosts.values()):
                    await server.start()
                await self._operate(self._nameserver(dns_server, doh), seen)
            finally:
                dns_server.stop()
                for server in (doh, *hosts.values()):
                    await server.stop()
        if dns_server.errors or escapes:
            raise HarnessError(f"server errors {dns_server.errors}, escapes {escapes}")
        seen.queries = dns_server.queries
        seen.requests = {address: server.requests for address, server in hosts.items()}
        return seen

    def _nameserver(self, dns_server: DnsServer, doh: HttpsServer) -> str:
        if self.case.vector.get("trust", {}).get("resolver_transport", "udp") == "doh":
            return f"https://127.0.0.1:{doh.port}/dns-query"
        return f"127.0.0.1#{dns_server.port}"

    def _host(self, host: Mapping[str, Any]) -> HttpsServer:
        authority = {"trusted": self.trusted, "untrusted": self.untrusted}
        return HttpsServer(
            [
                (tuple(c["names"]), authority[c.get("issuer", "trusted")].issue(c["names"]))
                for c in host["certificates"]
            ],
            documents=host.get("documents", {}),
            agent=host.get("agent", False),
        )

    def _isolate_environment(self, patch: pytest.MonkeyPatch) -> None:
        for variable in list(os.environ):
            if variable.startswith("DNS_AID_") or variable.upper() in _PROXY_VARS:
                patch.delenv(variable)
        patch.delenv("SSL_CERT_DIR", raising=False)
        patch.setenv("SSL_CERT_FILE", str(self.trusted.path))

    @staticmethod
    def _route_hosts(
        patch: pytest.MonkeyPatch,
        zone: Zone,
        hosts: Mapping[str, HttpsServer],
        seen: Observation,
        own_ports: Callable[[], set[int]],
    ) -> None:
        """Resolve names from the vector and connect only to its hosts."""
        real_getaddrinfo = socket.getaddrinfo
        real_connect = asyncio.BaseEventLoop.create_connection

        def getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
            text = host.decode() if isinstance(host, bytes) else str(host)
            try:
                ipaddress.ip_address(text)
            except ValueError:
                _, rdatas = zone.lookup(dns.name.from_text(text.lower()), "A")
                if not rdatas:
                    raise socket.gaierror(socket.EAI_NONAME, "not in vector") from None
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", (r.to_text(), int(port or 0)))
                    for r in rdatas
                ]
            return real_getaddrinfo(host, port, *args, **kwargs)

        async def create_connection(
            loop: Any, factory: Any, host: Any = None, port: Any = None, **kwargs: Any
        ) -> Any:
            if host == "127.0.0.1" and port in own_ports():
                return await real_connect(loop, factory, host, port, **kwargs)
            seen.dialled.append(str(host))
            if str(host) not in hosts:
                raise ConnectionRefusedError(f"{host}:{port} is not a host in this vector")
            return await real_connect(loop, factory, "127.0.0.1", hosts[str(host)].port, **kwargs)

        patch.setattr(socket, "getaddrinfo", getaddrinfo)
        patch.setattr(asyncio.BaseEventLoop, "create_connection", create_connection)

    @staticmethod
    def _guard_resolver(patch: pytest.MonkeyPatch, escapes: list[str], *, short: bool) -> None:
        """Log any use of the system resolver; shorten waits when queries are dropped."""
        real_reset = dns.resolver.BaseResolver.reset

        def reset(resolver: Any) -> None:
            real_reset(resolver)
            if short:
                resolver.timeout, resolver.lifetime = 0.1, 0.2

        def read_resolv_conf(resolver: Any, source: Any) -> None:
            escapes.append(f"system resolver read from {source}")
            raise dns.resolver.NoResolverConfiguration("blocked by the conformance bench")

        patch.setattr(dns.resolver.BaseResolver, "reset", reset)
        patch.setattr(dns.resolver.BaseResolver, "read_resolv_conf", read_resolv_conf)

    async def _operate(self, nameserver: str, seen: Observation) -> None:
        operation = self.case.vector["operation"]
        trust = self.case.vector.get("trust", {})
        try:
            result = await discover(
                operation["domain"],
                name=operation.get("name"),
                protocol=operation.get("protocol"),
                allow_legacy=trust.get("allow_legacy_names"),
                require_dnssec=trust.get("require_dnssec", False),
                use_http_index=operation.get("index") == "http",
                nameservers=nameserver,
            )
        except Exception as exc:
            # Only errors the client defines, or DNS errors it lets through,
            # are a report to the caller. Anything else is a crash.
            if not (
                type(exc).__module__.startswith("dns_aid.")
                or isinstance(exc, dns.exception.DNSException)
            ):
                raise
            seen.error = exc
            return
        seen.agents = result.agents
        seen.result = result.model_dump(
            mode="json", exclude={"query_time_ms": True, "agents": {"__all__": {"discovered_at"}}}
        )
        if operation.get("invoke"):
            async with AgentClient(SDKConfig(timeout_seconds=5.0)) as client:
                for agent in result.agents:
                    seen.invoked.append((await client.invoke(agent)).success)


# --- judging ---------------------------------------------------------------


def _agent_fields(agent: AgentRecord) -> dict[str, Any]:
    """The portable view of one agent (see the README's field table)."""
    return {
        "name": agent.name,
        "protocol": agent.protocol.value,
        "target": agent.target_host,
        "port": agent.port,
        "capabilities": agent.capabilities,
        "well_known": agent.well_known_path,
        "verified": bool(agent.dnssec_validated or agent.signature_verified or agent.dane_verified),
    }


def _matches(agent: AgentRecord, wanted: Mapping[str, Any]) -> bool:
    fields = _agent_fields(agent)
    return all(fields[key] == value for key, value in wanted.items())


def _decision_error(expected: str, seen: Observation, baseline: Observation | None) -> str | None:
    differs = seen.error is not None or (
        baseline is not None and seen.snapshot != baseline.snapshot
    )
    satisfied = {
        "found": seen.error is None and bool(seen.agents),
        "unspecified": True,
        "absent": not differs and not seen.agents,
        "failed": differs,
        "dropped": not seen.agents,
        "accepted": bool(seen.invoked) and all(seen.invoked),
        "rejected": not any(seen.invoked),
    }[expected]
    if satisfied:
        return None
    found = [_agent_fields(a) for a in seen.agents]
    return f"expected {expected!r}; agents={found} error={seen.error!r} invoked={seen.invoked}"


def judge(case: Case, seen: Observation, baseline: Observation | None) -> dict[str, str]:
    """Violated checks by name, empty when the client conforms."""
    expect = case.vector["expect"]
    problems: dict[str, str] = {}

    decision = _decision_error(expect["decision"], seen, baseline)
    if decision:
        problems["decision"] = decision

    fields = [_agent_fields(a) for a in seen.agents]
    if "agents" in expect:
        wanted = expect["agents"]
        unmatched = [w for w in wanted if not any(_matches(a, w) for a in seen.agents)]
        extra = [a for a in seen.agents if not any(_matches(a, w) for w in wanted)]
        if unmatched or extra or len(wanted) != len(seen.agents):
            problems["agents"] = f"expected exactly {wanted}, got {fields}"
    banned = [w for w in expect.get("forbidden_agents", []) for a in seen.agents if _matches(a, w)]
    if banned:
        problems["agents"] = f"forbidden {banned} present in {fields}"

    fallback = expect.get("fallback")
    if fallback:
        probes = {(p["name"], p["type"]) for p in fallback["queries"]}
        used = probes & set(seen.queries)
        if fallback["policy"] == "forbidden" and used:
            problems["fallback"] = f"forbidden fallback queries sent: {sorted(used)}"
        if fallback["policy"] == "required" and used != probes:
            problems["fallback"] = f"required fallback queries missing: {sorted(probes - used)}"

    if "allowed_query_names" in expect:
        allowed = set(expect["allowed_query_names"])
        stray = sorted({name for name, _ in seen.queries} - allowed)
        if stray:
            problems["dns"] = f"queried names nobody supplied: {stray}"

    http = expect.get("http", {})
    sent = {(h, r.method, r.path) for h, requests in seen.requests.items() for r in requests}
    listed = {(r["host"], r["method"], r["path"]) for r in http.get("requests", [])}
    complaints = []
    if http.get("exclusive") and sent - listed:
        complaints.append(f"unexpected requests {sorted(sent - listed)}")
    if listed - sent:
        complaints.append(f"missing requests {sorted(listed - sent)}")
    if not http.get("connections_allowed", True) and seen.dialled:
        complaints.append(f"connections opened to {sorted(set(seen.dialled))}")
    if complaints:
        problems["http"] = "; ".join(complaints)

    if "tls_name" in expect:
        names = {r.sni for requests in seen.requests.values() for r in requests}
        if names != {expect["tls_name"]}:
            problems["tls_name"] = (
                f"requests were sent over TLS sessions for {names}, not {expect['tls_name']!r}"
            )
    return problems
