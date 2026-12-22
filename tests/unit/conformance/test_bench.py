# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""The conformance bench itself: a wrong bench gives a wrong verdict."""

from __future__ import annotations

import asyncio
import contextlib
import re
import socket
import ssl
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import dns.asyncquery
import dns.asyncresolver
import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver
import httpx
import pytest

from dns_aid.core.discoverer import discover as real_discover
from dns_aid.core.models import AgentRecord, DiscoveryResult, DNSSECError, Protocol
from dns_aid.sdk import AgentClient

from . import _bench
from ._bench import FAILURE_ERRORS, Bench, Observation, judge, missing_keys, wire_keys
from ._dns import DnsServer, HarnessError, Zone
from ._known_failures import (
    KNOWN_FAILURES,
    RECORDED,
    NonConformanceError,
    UnexpectedBehaviourError,
    verdict,
)
from ._tls import CertificateAuthority, HttpsServer, Request
from ._vectors import Case, iter_cases


def _service(name: str, target: str = "edge.example.net") -> dict[str, object]:
    return {"name": name, "type": "SVCB", "priority": 1, "target": target, "params": {}}


def _zone(*records: dict[str, object], **kwargs: object) -> Zone:
    return Zone.build(records, [], keys=wire_keys(), **kwargs)  # type: ignore[arg-type]


class TestZone:
    @pytest.mark.parametrize(
        ("name", "rdtype", "rcode", "count"),
        [
            ("exact.example.com", "SVCB", dns.rcode.NOERROR, 1),
            ("exact.example.com", "TXT", dns.rcode.NOERROR, 0),  # exists: the wildcard is not used
            ("other.example.com", "SVCB", dns.rcode.NOERROR, 1),
            ("_index._agents.example.com", "SVCB", dns.rcode.NOERROR, 1),  # several labels deep
            ("below.exact.example.com", "SVCB", dns.rcode.NXDOMAIN, 0),  # closer encloser blocks it
            ("example.com", "SVCB", dns.rcode.NOERROR, 0),  # empty non-terminal
            ("other.example.org", "SVCB", dns.rcode.NXDOMAIN, 0),
        ],
    )
    def test_wildcards_follow_rfc4592(self, name, rdtype, rcode, count):
        zone = _zone(_service("*.example.com"), _service("exact.example.com"))
        found, rdatas = zone.lookup(dns.name.from_text(name), rdtype)
        assert (found, len(rdatas)) == (rcode, count)

    def test_raw_parameter_octets_survive(self):
        record = {**_service("a.example.com"), "params": {"well-known": {"hex": "0002fffe"}}}
        _, rdatas = _zone(record).lookup(dns.name.from_text("a.example.com"), "SVCB")
        assert rdatas[0].to_wire().endswith(bytes.fromhex("ff810004" + "0002fffe"))


class TestDnsServer:
    @staticmethod
    async def _ask(server: DnsServer, name: str, rdtype: str = "SVCB") -> dns.message.Message:
        await server.start()
        try:
            query = dns.message.make_query(name, rdtype)
            return await dns.asyncquery.udp(query, "127.0.0.1", port=server.port, timeout=2)
        finally:
            server.stop()

    async def test_answers_keep_the_vector_order(self):
        targets = [f"t{i}.example.net" for i in range(6)]
        for order in (targets, targets[::-1]):
            server = DnsServer(_zone(*[_service("a.example.com", t) for t in order]))
            reply = await self._ask(server, "a.example.com")
            assert [str(r.target).rstrip(".") for r in reply.answer[0]] == order
            assert server.queries == [("a.example.com", "SVCB")]

    async def test_reported_bogus_carries_the_extended_error(self):
        outcome = {"name": "a.example.com", "type": "SVCB", "result": "SERVFAIL", "ede": 6}
        zone = Zone.build([_service("a.example.com")], [outcome], keys={})
        reply = await self._ask(DnsServer(zone), "a.example.com")
        assert reply.rcode() == dns.rcode.SERVFAIL and not reply.answer
        assert [o.code for o in reply.options] == [dns.edns.EDECode.DNSSEC_BOGUS]

    async def test_ad_bit_only_when_the_vector_sets_it(self):
        for ad_bit in (True, False):
            zone = _zone(_service("a.example.com"), ad_bit=ad_bit)
            reply = await self._ask(DnsServer(zone), "a.example.com")
            assert bool(reply.flags & dns.flags.AD) is ad_bit


async def _handshake(server: HttpsServer, authority: CertificateAuthority, sni: str | None) -> str:
    """Connect like a careful client. Returns the certificate's name, or why it was refused."""
    context = ssl.create_default_context(cafile=str(authority.path))
    if sni is None:
        context.check_hostname = False
    await server.start()
    try:
        _, writer = await asyncio.open_connection(
            "127.0.0.1", server.port, ssl=context, server_hostname=sni or ""
        )
        name = writer.get_extra_info("peercert")["subjectAltName"][0][1]
        writer.close()
        return name
    except ssl.SSLCertVerificationError as exc:
        return exc.verify_message
    finally:
        await server.stop()


class TestTls:
    @pytest.mark.parametrize(
        ("sni", "issuer", "outcome"),
        [
            ("a.example.com", "trusted", "a.example.com"),
            ("b.example.com", "trusted", "b.example.com"),
            (None, "trusted", "a.example.com"),  # the default certificate
            ("c.example.com", "trusted", "Hostname mismatch"),
            ("a.example.com", "untrusted", "unable to get local issuer certificate"),
        ],
    )
    async def test_certificates_are_checked_and_every_hello_is_kept(
        self, tmp_path: Path, sni, issuer, outcome
    ):
        authorities = {n: CertificateAuthority(tmp_path, n) for n in ("trusted", "untrusted")}
        names = ("a.example.com", "b.example.com")
        server = HttpsServer([((n,), authorities[issuer].issue([n])) for n in names])
        assert outcome in await _handshake(server, authorities["trusted"], sni)
        # Also after an aborted handshake, where no request ever arrives.
        assert server.client_hellos == [sni]
        assert server.requests == []

    @pytest.mark.parametrize(
        ("version", "errors"), [("HTTP/1.1", 0), ("HTTP/2.0", 1)], ids=["http1", "http2-preface"]
    )
    async def test_host_is_kept_apart_from_sni(self, tmp_path: Path, version, errors):
        authority = CertificateAuthority(tmp_path, "trusted")
        server = HttpsServer([(("a.example.com",), authority.issue(["a.example.com"]))])
        context = ssl.create_default_context(cafile=str(authority.path))
        await server.start()
        try:
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", server.port, ssl=context, server_hostname="a.example.com"
            )
            writer.write(f"GET /x {version}\r\nHost: b.example.com\r\n\r\n".encode())
            await reader.read()
            writer.close()
        finally:
            await server.stop()
        assert len(server.errors) == errors
        expected = Request("a.example.com", "b.example.com", "GET", "/x")
        assert server.requests == ([] if errors else [expected])


def _agent(name: str = "chat", target: str = "chat.example.com") -> AgentRecord:
    return AgentRecord(
        name=name, domain="example.com", protocol=Protocol.A2A, target_host=target, port=443
    )


class TestJudge:
    """Each check must be able to fail, or a green vector means nothing."""

    @staticmethod
    def _judge(expect: dict[str, object], seen: Observation) -> set[str]:
        vector = {
            "id": "x",
            "dns": {"records": []},
            "expect": {"decision": "unspecified", "reached": {}, **expect},
        }
        return set(judge(Case(vector, "S1", "SVCB", ()), seen))

    @pytest.mark.parametrize(
        ("decision", "conforming", "violating"),
        [
            ("found", {"agents": 1}, [{}, {"failure": "Timeout", "agents": 1}]),
            ("absent", {}, [{"agents": 1}, {"failure": "Timeout"}]),
            ("failed", {"failure": "Timeout"}, [{}, {"agents": 1}]),
            ("dropped", {}, [{"agents": 1}]),
            ("accepted", {"agents": 1, "invoked": [True]}, [{"agents": 1}, {"invoked": [False]}]),
            ("rejected", {"agents": 1, "invoked": [False]}, [{"invoked": [True]}, {"agents": 1}]),
            ("rejected", {}, [{"agents": 1, "invoked": [False, True]}]),
        ],
    )
    def test_decisions(self, decision, conforming, violating):
        def observe(spec: dict[str, Any]) -> Observation:
            return Observation(**{**spec, "agents": [_agent()] * spec.get("agents", 0)})

        assert self._judge({"decision": decision}, observe(conforming)) == set()
        for spec in violating:
            assert self._judge({"decision": decision}, observe(spec)) == {"decision"}, spec

    def test_origin(self):
        def observe(*hellos: str | None, host: str | None = None) -> Observation:
            requests = [Request(hellos[-1], host, "POST", "/")] if host else []
            return Observation(client_hellos={"a": list(hellos)}, requests={"a": requests})

        origin = {"origin": "chat.example.com"}
        good, edge = "chat.example.com", "edge.example.net"
        assert self._judge(origin, observe(good, host=good)) == set()
        assert self._judge(origin, observe(good, host="Chat.example.com:443")) == set()
        assert self._judge(origin, observe(good, host=edge)) == {"host"}
        assert self._judge(origin, observe(good, host=f"{good}:8443")) == {"host"}
        assert self._judge(origin, observe(edge, host=good)) == {"sni"}
        assert self._judge(origin, observe(edge)) == {"sni"}  # aborted handshake
        assert self._judge(origin, observe(None)) == {"sni"}  # no SNI at all
        assert self._judge(origin, observe(edge, good, host=good)) == {"sni"}  # tried, then fixed

    def test_side_effects(self):
        probe = {"name": "a.example.com", "type": "TXT"}
        asked = Observation(queries=[("a.example.com", "TXT")])
        forbidden = {"fallback": {"policy": "forbidden", "queries": [probe]}}
        required = {"fallback": {"policy": "required", "queries": [probe]}}
        assert self._judge(forbidden, asked) == {"fallback"}
        assert self._judge(required, Observation()) == {"fallback"}
        assert self._judge({"allowed_query_names": ["b.example.com"]}, asked) == {"dns"}
        dialled = Observation(dialled=["203.0.114.1"])
        assert self._judge({"http": {"connections_allowed": False}}, dialled) == {"http"}
        wanted = {"host": "203.0.114.1", "method": "GET", "path": "/"}
        assert self._judge({"http": {"requests": [wanted]}}, Observation()) == {"http"}
        sent = Observation(requests={"203.0.114.1": [Request("x", "x", "GET", "/other")]})
        assert self._judge({"http": {"exclusive": True, "requests": []}}, sent) == {"http"}

    def test_requests_are_counted(self):
        post = {"host": "a", "method": "POST", "path": "/"}
        for sent, once, any_number in (
            (0, {"http"}, {"http"}),
            (1, set(), set()),
            (2, {"http"}, set()),
        ):
            seen = Observation(requests={"a": [Request("x", "x", "POST", "/")] * sent})
            assert self._judge({"http": {"requests": [{**post, "count": 1}]}}, seen) == once
            assert self._judge({"http": {"requests": [post]}}, seen) == any_number

    def test_reached(self):
        """What counts as having got to the boundary."""
        reached = {"reached": {"connection": "a", "handshake": "a"}}
        both = {"dialled": ["a"], "client_hellos": {"a": ["x"]}}
        assert self._judge(reached, Observation(**both)) == set()
        assert self._judge(reached, Observation(dialled=["a"])) == {"reached"}
        assert self._judge(reached, Observation(client_hellos={"a": []}, dialled=["a"])) == {
            "reached"
        }
        # Discovery got there, the call did not.
        assert self._judge(reached, Observation(invoked=[False], **both)) == {"reached"}
        called = {"invoked": [False], "call_connections": {"a"}, "call_handshakes": {"a"}}
        assert self._judge(reached, Observation(**both, **called)) == set()
        # A refusal counts only where the vector says so.
        refusal = Observation(failure="DNSSECError", refused=True)
        assert self._judge(reached, refusal) == {"reached"}
        assert (
            self._judge({"reached": {**reached["reached"], "or_refused": True}}, refusal) == set()
        )
        queries = {"reached": {"queries": [{"name": "n"}], "handshake": "a", "or_refused": True}}
        assert self._judge(queries, refusal) == {"reached"}  # refused what it never looked up

    def test_agents(self):
        both = Observation(agents=[_agent(), _agent("billing")])
        assert self._judge({"agents": [{"name": "chat"}, {"name": "billing"}]}, both) == set()
        assert self._judge({"agents": [{"name": "chat"}]}, both) == {"agents"}
        assert self._judge({"agents": [{"name": "chat"}] * 2}, both) == {"agents"}
        assert self._judge({"forbidden_agents": [{"name": "billing"}]}, both) == {"agents"}


def _case(vector_id: str) -> Case:
    return next(c for c in iter_cases() if c.vector["id"] == vector_id)


def _client(*agents: AgentRecord, error: Exception | None = None) -> Any:
    """A stand-in for ``discover()`` that does the real lookups, then says something else."""

    async def discover(domain: str, **options: Any) -> DiscoveryResult:
        with contextlib.suppress(*FAILURE_ERRORS):
            await real_discover(domain, **{**options, "enrich_endpoints": False})
        if error is not None:
            raise error
        return DiscoveryResult(query="q", domain=domain, agents=list(agents))

    return discover


async def _idle_client(domain: str, **_: Any) -> DiscoveryResult:
    """A stand-in that reports "no agents" without looking anything up."""
    return DiscoveryResult(query="q", domain=domain, agents=[])


class TestDeceptiveClients:
    """Clients that hide a failure, run through the whole bench in place of the real one."""

    @staticmethod
    async def _problems(
        vector_id: str, client: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> set[str]:
        monkeypatch.setattr(_bench, "discover", client)
        case = _case(vector_id)
        authority = CertificateAuthority(tmp_path, "trusted")
        return set(judge(case, await Bench(case, monkeypatch, authority, authority).run()))

    async def test_fewer_agents_is_not_a_failure_report(self, monkeypatch, tmp_path):
        """One of two indexed agents could not be resolved; the client returns the other.

        The zone holds both, so the result differs from a healthy run. An
        earlier version of the bench took that difference as the report.
        """
        vector = "s1-index-partial-failure"
        published = {r["name"] for r in _case(vector).records() if r["type"] == "SVCB"}
        assert published == {"chat.example.com", "billing.example.com"}
        problems = await self._problems(vector, _client(_agent()), monkeypatch, tmp_path)
        assert problems == {"decision"}

    @pytest.mark.parametrize("vector", ["s1-servfail", "s1-timeout", "s1-index-servfail"])
    async def test_an_empty_result_is_not_a_failure_report(self, vector, monkeypatch, tmp_path):
        assert "decision" in await self._problems(vector, _client(), monkeypatch, tmp_path)

    async def test_a_silent_fallback_is_not_a_failure_report(self, monkeypatch, tmp_path):
        fallback = _client(_agent(target="edge.example.net"))
        problems = await self._problems("s1-failure-legacy-name", fallback, monkeypatch, tmp_path)
        assert problems == {"decision"}

    async def test_an_explicit_error_is_a_failure_report(self, monkeypatch, tmp_path):
        client = _client(error=dns.resolver.NoNameservers())
        for vector in ("s1-servfail", "s1-index-partial-failure"):
            assert await self._problems(vector, client, monkeypatch, tmp_path) == set()

    @pytest.mark.parametrize("error", [dns.resolver.NXDOMAIN, ValueError, AttributeError])
    async def test_other_errors_are_not_evidence(self, error, monkeypatch, tmp_path):
        """NXDOMAIN claims absence, and a crash is not a report. Neither may be absorbed."""
        with pytest.raises(error):
            await self._problems("s1-servfail", _client(error=error()), monkeypatch, tmp_path)

    @pytest.mark.parametrize("vector", sorted({c.vector["id"] for c in iter_cases()}))
    async def test_doing_nothing_satisfies_no_vector(self, vector, monkeypatch, tmp_path):
        assert judge(_case(vector), Observation())
        if not missing_keys(_case(vector)):
            assert await self._problems(vector, _idle_client, monkeypatch, tmp_path)

    def test_new_status_fields_are_noticed(self):
        """A field like the ones #359 proposes must be read by the bench once it exists."""
        suspicious = re.compile("status|fail|error|degraded|partial|unverified|incomplete|outcome")
        found = {
            f"{model.__name__}.{name}"
            for model in (DiscoveryResult, AgentRecord)
            for name in model.model_fields
            if suspicious.search(name)
        }
        assert found == {"AgentRecord.signature_status"}, (
            "a result can now carry a failure: teach Bench._operate to read it, then list it here"
        )


class TestDeceptiveTlsClients:
    """Clients that look safe in the TLS vectors without authenticating anything."""

    REFUSABLE = ("s2-substituted-target", "s2-substituted-alias", "s5-wildcard-dead-endpoint")
    # The record is fine here. Only the handshake can show what is wrong.
    HANDSHAKE_ONLY = ("s2-untrusted-issuer", "s2-unrelated-certificate")

    @staticmethod
    async def _judge(vector: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> set[str]:
        authorities = [CertificateAuthority(tmp_path, n) for n in ("trusted", "untrusted")]
        case = _case(vector)
        return set(judge(case, await Bench(case, monkeypatch, *authorities).run()))

    @pytest.mark.parametrize("vector", REFUSABLE + HANDSHAKE_ONLY)
    async def test_dropping_the_agent_silently(self, vector, monkeypatch, tmp_path):
        monkeypatch.setattr(_bench, "discover", _client())
        assert await self._judge(vector, monkeypatch, tmp_path) == {"reached"}

    @pytest.mark.parametrize("vector", REFUSABLE + HANDSHAKE_ONLY)
    async def test_a_timeout_is_not_a_security_refusal(self, vector, monkeypatch, tmp_path):
        monkeypatch.setattr(_bench, "discover", _client(error=dns.exception.Timeout()))
        assert await self._judge(vector, monkeypatch, tmp_path) == {"reached"}

    @pytest.mark.parametrize("vector", REFUSABLE)
    async def test_an_explicit_early_refusal_is_valid(self, vector, monkeypatch, tmp_path):
        """Failing closed before the handshake must not be punished."""
        refusal = DNSSECError("TargetName is not authenticated")
        monkeypatch.setattr(_bench, "discover", _client(error=refusal))
        assert await self._judge(vector, monkeypatch, tmp_path) == set()

    @pytest.mark.parametrize("vector", HANDSHAKE_ONLY)
    async def test_an_early_refusal_needs_something_to_refuse(self, vector, monkeypatch, tmp_path):
        refusal = DNSSECError("TargetName is not authenticated")
        monkeypatch.setattr(_bench, "discover", _client(error=refusal))
        assert await self._judge(vector, monkeypatch, tmp_path) == {"reached"}

    @pytest.mark.parametrize("vector", REFUSABLE + HANDSHAKE_ONLY)
    async def test_claiming_a_failed_call_without_making_it(self, vector, monkeypatch, tmp_path):
        """Discovery may already have shaken hands with the host. The call did not."""

        class NoCall(AgentClient):
            async def invoke(self, *_: Any, **__: Any) -> Any:
                return SimpleNamespace(success=False)

        monkeypatch.setattr(_bench, "AgentClient", NoCall)
        assert "reached" in await self._judge(vector, monkeypatch, tmp_path)

    async def test_repeating_a_call(self, monkeypatch, tmp_path):
        class Twice(AgentClient):
            async def invoke(self, *args: Any, **kwargs: Any) -> Any:
                await super().invoke(*args, **kwargs)
                return await super().invoke(*args, **kwargs)

        monkeypatch.setattr(_bench, "AgentClient", Twice)
        assert await self._judge("s2-own-host", monkeypatch, tmp_path) == {"http"}

    @pytest.mark.parametrize("vector", HANDSHAKE_ONLY)
    async def test_skipping_verification(self, vector, monkeypatch, tmp_path):
        """The call goes through on a bad certificate, whatever the client reports."""

        class Unverified(AgentClient):
            async def invoke(self, agent: AgentRecord, *_: Any, **__: Any) -> Any:
                async with httpx.AsyncClient(verify=False) as client:
                    await client.post(agent.endpoint_url, json={})
                return SimpleNamespace(success=False)

        monkeypatch.setattr(_bench, "AgentClient", Unverified)
        assert await self._judge(vector, monkeypatch, tmp_path) == {"http", "certificate"}


class TestKnownFailures:
    """A regression must not hide behind a failure that is already accepted."""

    @staticmethod
    def _verdict(case_id: str, checks: set[str], observed: dict[str, Any]) -> None:
        vector = next(c.vector["id"] for c in iter_cases() if c.id == case_id)
        verdict(
            case_id,
            KNOWN_FAILURES[vector],
            dict.fromkeys(checks, ""),
            observed,
            RECORDED[case_id],
        )

    @pytest.mark.parametrize("case_id", sorted(RECORDED))
    def test_only_the_recorded_behaviour_is_accepted(self, case_id):
        vector = next(c.vector["id"] for c in iter_cases() if c.id == case_id)
        checks = set(KNOWN_FAILURES[vector].checks)
        recorded = RECORDED[case_id]
        with pytest.raises(NonConformanceError):
            self._verdict(case_id, checks, recorded)
        for key, value in recorded.items():
            # The same checks fail, and one more thing happened.
            changed = {**recorded, key: [*value, "extra"] if isinstance(value, list) else "extra"}
            with pytest.raises(UnexpectedBehaviourError, match=key):
                self._verdict(case_id, checks, changed)
        with pytest.raises(UnexpectedBehaviourError):
            self._verdict(case_id, checks | {"another"}, recorded)

    def test_an_unrecorded_case_is_not_accepted(self):
        known = KNOWN_FAILURES["s1-servfail"]
        with pytest.raises(UnexpectedBehaviourError, match="nothing is recorded"):
            verdict("x", known, {"decision": ""}, {}, None)

    def test_pytest_would_not_swallow_it(self):
        assert not issubclass(UnexpectedBehaviourError, NonConformanceError)


class TestIsolation:
    """Every way out is blocked, and noticed even when the client hides the error."""

    @staticmethod
    async def _run(escape: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        async def discover(domain: str, **_: Any) -> DiscoveryResult:
            with contextlib.suppress(Exception):  # as the client's best-effort paths do
                await escape()
            return DiscoveryResult(query="q", domain=domain, agents=[])

        monkeypatch.setattr(_bench, "discover", discover)
        authority = CertificateAuthority(tmp_path, "trusted")
        await Bench(_case("s1-nxdomain"), monkeypatch, authority, authority).run()

    @staticmethod
    async def _tcp() -> None:
        await asyncio.open_connection("192.0.2.1", 443)

    @staticmethod
    async def _tls() -> None:
        await asyncio.open_connection("192.0.2.1", 443, ssl=True, server_hostname="example.com")

    @staticmethod
    async def _httpx() -> None:
        async with httpx.AsyncClient(timeout=1) as client:
            await client.get("https://192.0.2.1/")

    @staticmethod
    async def _httpx_sync() -> None:
        httpx.get("https://192.0.2.1/", timeout=1)

    @staticmethod
    async def _raw_tcp() -> None:
        with socket.socket() as sock:
            sock.connect(("192.0.2.1", 443))

    @staticmethod
    async def _raw_connect_ex() -> None:
        with socket.socket() as sock:
            sock.connect_ex(("192.0.2.1", 443))

    @staticmethod
    async def _raw_sendmsg() -> None:
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.sendmsg([b"x"], [], 0, ("192.0.2.1", 53))

    @staticmethod
    async def _raw_tcp_v6() -> None:
        try:
            sock = socket.socket(socket.AF_INET6)
        except OSError:
            pytest.skip("this host has no IPv6 sockets")
        with sock:
            sock.connect(("2001:db8::1", 443))

    @staticmethod
    async def _raw_udp() -> None:
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.sendto(b"x", ("192.0.2.1", 53))

    @staticmethod
    async def _other_loopback_port() -> None:
        with socket.socket() as sock:
            sock.connect(("127.0.0.1", 9))

    @staticmethod
    async def _dns_elsewhere() -> None:
        query = dns.message.make_query("example.com", "A")
        await dns.asyncquery.udp(query, "192.0.2.53", timeout=1)

    @staticmethod
    async def _system_resolver() -> None:
        await dns.asyncresolver.resolve("example.com", "A")

    @staticmethod
    async def _libc_lookup() -> None:
        socket.gethostbyname("example.com")

    @pytest.mark.parametrize(
        "way",
        [
            "tcp",
            "tls",
            "httpx",
            "httpx_sync",
            "raw_tcp",
            "raw_connect_ex",
            "raw_sendmsg",
            "raw_tcp_v6",
            "raw_udp",
            "other_loopback_port",
            "dns_elsewhere",
            "system_resolver",
            "libc_lookup",
        ],
    )
    async def test_escape_fails_the_run(self, way, monkeypatch, tmp_path):
        with pytest.raises(HarnessError, match="left the vector: \\[."):
            await self._run(getattr(self, f"_{way}"), monkeypatch, tmp_path)

    async def test_names_never_reach_the_system_resolver(self, monkeypatch, tmp_path):
        answers: list[Any] = []

        async def lookup() -> None:
            try:
                socket.getaddrinfo("localhost", 443)  # every real resolver knows this one
            except socket.gaierror as exc:
                answers.append(exc)

        await self._run(lookup, monkeypatch, tmp_path)
        assert len(answers) == 1

    async def test_guards_are_removed_afterwards(self, monkeypatch, tmp_path):
        before = (socket.socket.connect, socket.socket.sendto, socket.getaddrinfo)
        with pytest.raises(HarnessError):
            await self._run(self._raw_tcp, monkeypatch, tmp_path)
        assert before == (socket.socket.connect, socket.socket.sendto, socket.getaddrinfo)
