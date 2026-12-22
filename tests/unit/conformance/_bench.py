# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Run one vector against the real Python client and judge what happened.

The client's public entry points (``discover()`` and ``AgentClient.invoke()``)
run unmodified. Only the edges of the process are replaced:

- DNS goes to a loopback server through the public ``nameservers=`` option.
- Host names resolve from the vector's A records, so the SSRF guard and its
  address pinning stay active and see public addresses.
- A TCP connection to one of those addresses lands on the matching loopback
  TLS server. ``_isolation`` turns any other traffic into a test failure.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import dns.exception
import dns.resolver
import pytest

from dns_aid.core.discoverer import discover
from dns_aid.core.models import DNS_AID_KEY_MAP, AgentRecord, DNSSECError
from dns_aid.sdk import AgentClient, SDKConfig

from . import _isolation
from ._dns import DnsServer, HarnessError, Zone
from ._tls import CertificateAuthority, HttpsServer, Request
from ._vectors import Case

# Errors with which the client tells its caller that a lookup or its
# validation failed. NXDOMAIN and NoAnswer are DNS errors too, but they mean
# absence, so they are not here. An error not listed is not caught: a new type
# has to be looked at before it counts as evidence.
FAILURE_ERRORS: tuple[type[Exception], ...] = (
    DNSSECError,
    dns.resolver.NoNameservers,
    dns.exception.Timeout,
)

# The ones that say "I looked at this and will not use it". Only these can stand
# in for a connection. A timeout cannot, and neither can InvocationStatus.REFUSED,
# which this client also uses for an ordinary ConnectError.
SECURITY_REFUSALS: tuple[type[Exception], ...] = (DNSSECError,)


@dataclass
class Observation:
    """Everything a caller, or the network, could see from one run.

    ``failure`` is the explicit evidence that the client reported a failure.
    ``DiscoveryResult`` has no field for that today, so an error is the only
    form. If #359 adds one, read it in :meth:`Bench._operate`; a test in
    ``test_bench.py`` fails until that is done.
    """

    agents: list[AgentRecord] = field(default_factory=list)
    failure: str | None = None
    refused: bool = False  # ``failure`` is one of SECURITY_REFUSALS
    invoked: list[bool] = field(default_factory=list)
    queries: list[tuple[str, str]] = field(default_factory=list)
    lookups: list[str] = field(default_factory=list)
    dialled: list[str] = field(default_factory=list)
    client_hellos: dict[str, list[str | None]] = field(default_factory=dict)
    requests: dict[str, list[Request]] = field(default_factory=dict)
    # Addresses the calls themselves got to. ``dialled`` and ``client_hellos``
    # also cover discovery, which may contact the same host for a descriptor.
    call_connections: set[str] = field(default_factory=set)
    call_handshakes: set[str] = field(default_factory=set)

    def fingerprint(self) -> dict[str, Any]:
        """The whole observation in comparable form.

        Requests keep duplicates. The rest are sets, because how often a
        dropped query is retried depends on timing.
        """
        return {
            "failure": self.failure,
            "agents": sorted((_agent_fields(a) for a in self.agents), key=repr),
            "invoked": self.invoked,
            "queries": sorted({f"{name} {rdtype}" for name, rdtype in self.queries}),
            "lookups": sorted(set(self.lookups)),
            "dialled": sorted(set(self.dialled)),
            "client_hellos": sorted(
                {f"{h} {s}" for h, ss in self.client_hellos.items() for s in ss}
            ),
            "requests": sorted(
                f"{address} sni={r.sni} host={r.host} {r.method} {r.path}"
                for address, requests in self.requests.items()
                for r in requests
            ),
            "call_connections": sorted(self.call_connections),
            "call_handshakes": sorted(self.call_handshakes),
        }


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

    async def run(self) -> Observation:
        """Run the vector's operation once.

        Raises:
            HarnessError: the bench could not do its job, or the client tried
                to reach something outside the vector.
        """
        vector, trust = self.case.vector, self.case.vector.get("trust", {})
        outcomes = self.case.outcomes()
        zone = Zone.build(
            [_encode(r) for r in self.case.records()],
            outcomes,
            keys=wire_keys(),
            ad_bit=vector["dns"].get("ad_bit", False),
        )
        dns_server = DnsServer(zone)
        hosts = {h["address"]: self._host(h) for h in vector.get("hosts", [])}
        servers = list(hosts.values())
        doh: HttpsServer | None = None
        if trust.get("resolver_transport", "udp") == "doh":
            doh = self._resolver_endpoint(dns_server, trust)
            servers.append(doh)
        else:
            await dns_server.start()
        seen, escapes = Observation(), []  # type: tuple[Observation, list[str]]

        def own_ports() -> set[int]:
            return {s.port for s in servers} | {dns_server.port}

        try:
            for server in servers:
                await server.start()
            nameserver = (
                f"https://127.0.0.1:{doh.port}/dns-query" if doh else f"127.0.0.1#{dns_server.port}"
            )
            ports: dict[str, int | None] = {a: s.port for a, s in hosts.items()}
            ports.update(dict.fromkeys(vector.get("unreachable", [])))
            with self.monkeypatch.context() as patch:
                _isolation.isolate_environment(patch, self.trusted.path)
                _isolation.guard_sockets(patch, own_ports, escapes)
                _isolation.guard_lookups(patch, zone, seen.lookups, escapes)
                _isolation.route_connections(patch, ports, own_ports, seen.dialled, escapes)
                if trust.get("resolver_issuer") == "untrusted" or any(
                    o["result"] == "TIMEOUT" for o in outcomes
                ):
                    _shorten_waits(patch)
                await self._operate(nameserver, hosts, seen)
        finally:
            dns_server.stop()
            for server in servers:
                await server.stop()
        errors = dns_server.errors + [e for s in servers for e in s.errors]
        if errors or escapes:
            raise HarnessError(f"left the vector: {escapes}; server errors: {errors}")
        seen.queries = dns_server.queries
        seen.client_hellos = {address: s.client_hellos for address, s in hosts.items()}
        if doh:
            seen.client_hellos["resolver"] = doh.client_hellos
        seen.requests = {address: s.requests for address, s in hosts.items()}
        return seen

    def _resolver_endpoint(self, dns_server: DnsServer, trust: Mapping[str, Any]) -> HttpsServer:
        """The same resolver over DNS over HTTPS. The UDP one is then not started."""
        authority = self._authority(trust.get("resolver_issuer", "trusted"))
        certificate = authority.issue(["resolver.test"], address="127.0.0.1")
        return HttpsServer([((), certificate)], respond=dns_server.answer)

    def _authority(self, issuer: str) -> CertificateAuthority:
        return {"trusted": self.trusted, "untrusted": self.untrusted}[issuer]

    def _host(self, host: Mapping[str, Any]) -> HttpsServer:
        return HttpsServer(
            [
                (tuple(c["names"]), self._authority(c.get("issuer", "trusted")).issue(c["names"]))
                for c in host["certificates"]
            ],
            documents=host.get("documents", {}),
            agent=host.get("agent", False),
        )

    async def _operate(
        self, nameserver: str, hosts: Mapping[str, HttpsServer], seen: Observation
    ) -> None:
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
        except FAILURE_ERRORS as exc:
            seen.failure = type(exc).__name__
            seen.refused = isinstance(exc, SECURITY_REFUSALS)
            return
        seen.agents = result.agents
        if operation.get("invoke"):
            dialled = len(seen.dialled)
            hellos = {address: len(s.client_hellos) for address, s in hosts.items()}
            async with AgentClient(SDKConfig(timeout_seconds=5.0)) as client:
                for agent in result.agents:
                    seen.invoked.append((await client.invoke(agent)).success)
            seen.call_connections = set(seen.dialled[dialled:])
            seen.call_handshakes = {
                address for address, s in hosts.items() if len(s.client_hellos) > hellos[address]
            }


def _shorten_waits(patch: pytest.MonkeyPatch) -> None:
    """Give up on an unusable resolver after a moment instead of five seconds."""
    real_reset = dns.resolver.BaseResolver.reset

    def reset(resolver: Any) -> None:
        real_reset(resolver)
        resolver.timeout, resolver.lifetime = 0.2, 0.4

    patch.setattr(dns.resolver.BaseResolver, "reset", reset)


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


def _decision_error(expected: str, seen: Observation) -> str | None:
    satisfied = {
        "found": seen.failure is None and bool(seen.agents),
        "absent": seen.failure is None and not seen.agents,
        # Fewer agents, or none, is not a report. The client has to say so.
        "failed": seen.failure is not None,
        "dropped": not seen.agents,
        "accepted": bool(seen.invoked) and all(seen.invoked),
        # Nothing to call, or every call failed. An agent that was returned and
        # never called is neither. ``reached`` rules out not having tried.
        "rejected": not any(seen.invoked) and bool(seen.invoked) == bool(seen.agents),
        "unspecified": True,
    }[expected]
    if satisfied:
        return None
    found = [_agent_fields(a) for a in seen.agents]
    return f"expected {expected!r}; agents={found} failure={seen.failure} invoked={seen.invoked}"


def _authority_name(host: str | None) -> str | None:
    """The name in a Host header. A default ``:443`` is the same authority."""
    return host.removesuffix(":443").lower() if host is not None else None


def _origin_errors(origin: str, seen: Observation) -> dict[str, str]:
    """Every handshake, aborted ones included, and every request must name the origin."""
    problems = {}
    hellos = {sni for snis in seen.client_hellos.values() for sni in snis}
    if hellos - {origin}:
        problems["sni"] = f"TLS was started for {sorted(map(str, hellos))}, not {origin!r}"
    names = {_authority_name(r.host) for requests in seen.requests.values() for r in requests}
    if names - {origin}:
        problems["host"] = f"requests were addressed to {sorted(map(str, names))}, not {origin!r}"
    return problems


def _reached_error(case: Case, seen: Observation) -> str | None:
    """Did the client get to the boundary, or explicitly refuse the record before it?"""
    reached = case.vector["expect"]["reached"]
    missing = [
        f"query {name} {rdtype or ''}".rstrip()
        for name, rdtype in case.reached_queries()
        if not any(n == name and rdtype in (None, t) for n, t in seen.queries)
    ]
    if not (reached.get("or_refused") and seen.refused):
        # If an agent was called, the call has to get there, not just discovery.
        connections = seen.call_connections if seen.invoked else set(seen.dialled)
        handshakes = (
            seen.call_handshakes
            if seen.invoked
            else {address for address, hellos in seen.client_hellos.items() if hellos}
        )
        if "connection" in reached and reached["connection"] not in connections:
            missing.append(f"connection to {reached['connection']}")
        if "handshake" in reached and reached["handshake"] not in handshakes:
            missing.append(f"TLS handshake with {reached['handshake']}")
    return f"the client never got to: {', '.join(missing)}" if missing else None


def _certificate_errors(case: Case, origin: str, seen: Observation) -> list[str]:
    """Requests sent over a session whose certificate does not authenticate the origin."""
    bad = []
    for host in case.vector.get("hosts", []):
        for request in seen.requests.get(host["address"], []):
            served = next(
                (c for c in host["certificates"] if request.sni in c["names"]),
                host["certificates"][0],
            )
            if origin not in served["names"] or served.get("issuer") == "untrusted":
                bad.append(f"{request.method} {request.path} to {host['address']}")
    return bad


def _http_errors(http: Mapping[str, Any], seen: Observation) -> list[str]:
    """Compare requests by number, so a repeated one is not lost."""
    sent = Counter((h, r.method, r.path) for h, rs in seen.requests.items() for r in rs)
    listed = {(r["host"], r["method"], r["path"]): r.get("count") for r in http.get("requests", [])}
    errors = [
        f"{' '.join(key)} arrived {sent[key]} times, expected {count or 'at least 1'}"
        for key, count in listed.items()
        if (sent[key] != count if count else not sent[key])
    ]
    if http.get("exclusive"):
        errors += [f"unexpected {n}x {' '.join(k)}" for k, n in sent.items() if k not in listed]
    if not http.get("connections_allowed", True) and seen.dialled:
        errors.append(f"connections opened to {sorted(set(seen.dialled))}")
    return errors


def judge(case: Case, seen: Observation) -> dict[str, str]:
    """Violated checks by name, empty when the client conforms."""
    expect = case.vector["expect"]
    problems: dict[str, str] = {}

    decision = _decision_error(expect["decision"], seen)
    if decision:
        problems["decision"] = decision

    unreached = _reached_error(case, seen)
    if unreached:
        problems["reached"] = unreached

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

    http = _http_errors(expect.get("http", {}), seen)
    if http:
        problems["http"] = "; ".join(http)

    if "origin" in expect:
        problems.update(_origin_errors(expect["origin"], seen))
        certificate = _certificate_errors(case, expect["origin"], seen)
        if certificate:
            problems["certificate"] = f"sent without authenticating the origin: {certificate}"
    return problems
