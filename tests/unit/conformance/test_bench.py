# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""The conformance bench itself: a wrong bench gives a wrong verdict."""

from __future__ import annotations

import asyncio
import ssl
from pathlib import Path

import dns.asyncquery
import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import pytest

from ._bench import Observation, judge, wire_keys
from ._dns import DnsServer, Zone
from ._tls import CertificateAuthority, HttpsServer
from ._vectors import Case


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

    async def test_bogus_carries_the_extended_error(self):
        outcome = {"name": "a.example.com", "type": "SVCB", "result": "SERVFAIL", "ede": 6}
        zone = Zone.build([_service("a.example.com")], [outcome], keys={})
        reply = await self._ask(DnsServer(zone), "a.example.com")
        assert reply.rcode() == dns.rcode.SERVFAIL and not reply.answer
        assert [o.code for o in reply.options] == [dns.edns.EDECode.DNSSEC_BOGUS]

    async def test_ad_bit_only_when_authenticated(self):
        for authenticated in (True, False):
            zone = _zone(_service("a.example.com"), authenticated=authenticated)
            reply = await self._ask(DnsServer(zone), "a.example.com")
            assert bool(reply.flags & dns.flags.AD) is authenticated


class TestTls:
    @pytest.mark.parametrize(
        ("sni", "issuer", "outcome"),
        [
            ("a.example.com", "trusted", "a.example.com"),
            ("b.example.com", "trusted", "b.example.com"),
            ("c.example.com", "trusted", "Hostname mismatch"),
            ("a.example.com", "untrusted", "unable to get local issuer certificate"),
        ],
    )
    async def test_certificates_are_really_checked(self, tmp_path: Path, sni, issuer, outcome):
        authorities = {n: CertificateAuthority(tmp_path, n) for n in ("trusted", "untrusted")}
        names = ("a.example.com", "b.example.com")
        server = HttpsServer([((n,), authorities[issuer].issue([n])) for n in names])
        context = ssl.create_default_context(cafile=str(authorities["trusted"].path))
        await server.start()
        try:
            _, writer = await asyncio.open_connection(
                "127.0.0.1", server.port, ssl=context, server_hostname=sni
            )
            certificate = writer.get_extra_info("peercert")
            writer.close()
            assert certificate["subjectAltName"] == (("DNS", outcome),)
        except ssl.SSLCertVerificationError as exc:
            assert outcome in str(exc)
        finally:
            await server.stop()
        assert server.requests == []


class TestJudge:
    """Each check must be able to fail, or a green vector means nothing."""

    @staticmethod
    def _judge(expect: dict[str, object], seen: Observation, baseline: Observation | None = None):
        vector = {
            "id": "x",
            "dns": {"records": []},
            "expect": {"decision": "unspecified", **expect},
        }
        return set(judge(Case(vector, "S1", "SVCB", ()), seen, baseline))

    def test_a_failure_must_differ_from_absence(self):
        empty = Observation(result={"agents": []})
        marked = Observation(result={"agents": [], "status": "failed"})
        raised = Observation(error=RuntimeError("lookup failed"))
        assert self._judge({"decision": "failed"}, empty, empty) == {"decision"}
        assert self._judge({"decision": "failed"}, marked, empty) == set()
        assert self._judge({"decision": "failed"}, raised, empty) == set()
        assert self._judge({"decision": "absent"}, marked, empty) == {"decision"}

    def test_accepted_needs_a_successful_call(self):
        assert self._judge({"decision": "accepted"}, Observation()) == {"decision"}
        assert self._judge({"decision": "accepted"}, Observation(invoked=[False])) == {"decision"}
        assert self._judge({"decision": "rejected"}, Observation(invoked=[True])) == {"decision"}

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
        assert self._judge({"tls_name": "a.example.com"}, Observation()) == {"tls_name"}
        wanted = {"host": "203.0.114.1", "method": "GET", "path": "/"}
        assert self._judge({"http": {"requests": [wanted]}}, Observation()) == {"http"}
