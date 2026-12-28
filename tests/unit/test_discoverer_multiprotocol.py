# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Discovery at an owner that publishes more than one agent protocol.

draft-02 §3.1.1 puts one SVCB record per protocol in the RRset at the flat
owner. The reported protocol must follow the request and SvcPriority, not
the order the resolver rotates the RRset into.
"""

from __future__ import annotations

import itertools
from unittest.mock import AsyncMock, MagicMock, patch

import dns.name
import dns.rdata
import dns.resolver
import pytest

from dns_aid.core.discoverer import (
    _discover_agents_in_zone,
    _query_owner_agents,
    _query_single_agent,
    _select_service_rdatas,
    discover,
)
from dns_aid.core.indexer import IndexEntry
from dns_aid.core.models import Protocol

A2A = dns.rdata.from_text("IN", "SVCB", '1 a2a.example.com. alpn="a2a" port=443')
MCP = dns.rdata.from_text("IN", "SVCB", '2 mcp.example.com. alpn="mcp" port=443')
WEBMCP = dns.rdata.from_text(
    "IN", "SVCB", '3 site.example.com. alpn="https" port=443 key65402="webmcp"'
)
FOREIGN = dns.rdata.from_text("IN", "SVCB", '1 site.example.com. alpn="h2" port=443 key65420="a2a"')


def _pairs(*rdatas) -> list[tuple[str, object]]:
    """``(owner, rdata)`` pairs as _service_mode_rdatas returns them."""
    return [("concessions.example.com", r) for r in rdatas]


def _select(rdatas, protocol, **kwargs) -> list:
    return [r for _owner, r in _select_service_rdatas(_pairs(*rdatas), protocol, **kwargs)]


class _Answer(list):
    canonical_name: dns.name.Name


def _resolver(svcb_by_name: dict[str, list]) -> MagicMock:
    async def resolve(qname, rdtype, *args, **kwargs):
        name = str(qname).rstrip(".")
        if rdtype == "SVCB" and name in svcb_by_name:
            answer = _Answer(svcb_by_name[name])
            answer.canonical_name = dns.name.from_text(name)
            return answer
        raise dns.resolver.NoAnswer()

    resolver = MagicMock()
    resolver.resolve = AsyncMock(side_effect=resolve)
    return resolver


def _patched(svcb_by_name: dict[str, list]):
    mod = patch("dns_aid.core.discoverer.dns.asyncresolver")
    return mod, _resolver(svcb_by_name)


class TestSelectServiceRdatas:
    @pytest.mark.parametrize("order", list(itertools.permutations([A2A, MCP])))
    def test_matching_protocol_wins_in_any_order(self, order):
        assert _select(list(order), Protocol.MCP, all_protocols=False) == [MCP]
        assert _select(list(order), Protocol.A2A, all_protocols=False) == [A2A]

    @pytest.mark.parametrize("order", list(itertools.permutations([A2A, MCP])))
    def test_no_match_falls_back_to_lowest_priority(self, order):
        assert _select(list(order), Protocol.HTTPS, all_protocols=False) == [A2A]

    @pytest.mark.parametrize("order", list(itertools.permutations([A2A, MCP, FOREIGN])))
    def test_record_naming_no_protocol_does_not_shadow_probe(self, order):
        # FOREIGN (alpn h2, priority 1) names no protocol; it must not stand
        # in for mcp when a real mcp record (priority 2) exists.
        picked = _select(list(order), Protocol.MCP, all_protocols=True)
        assert picked == [A2A, MCP]
        single = _select(list(order), Protocol.MCP, all_protocols=False)
        assert single == [MCP]

    @pytest.mark.parametrize("order", [[FOREIGN, A2A], [A2A, FOREIGN]])
    def test_record_naming_no_protocol_used_when_nothing_else(self, order):
        assert _select(order, Protocol.MCP, all_protocols=True) == [A2A, FOREIGN]
        assert _select(order, Protocol.MCP, all_protocols=False) == [FOREIGN]

    @pytest.mark.parametrize("order", list(itertools.permutations([A2A, MCP])))
    def test_strict_no_match_returns_nothing(self, order):
        assert _select(list(order), Protocol.HTTPS, all_protocols=False, strict_protocol=True) == []

    def test_equal_priority_tie_keeps_answer_order_per_protocol(self):
        mcp_a = dns.rdata.from_text("IN", "SVCB", '1 a.example.com. alpn="mcp"')
        mcp_b = dns.rdata.from_text("IN", "SVCB", '1 b.example.com. alpn="mcp"')
        a2a = dns.rdata.from_text("IN", "SVCB", '1 c.example.com. alpn="a2a"')
        # Same priority: the stable sort keeps the resolver's order, which is
        # how RFC 9460 §2.4.1 load-spreading across equal priorities works.
        assert _select([mcp_a, mcp_b, a2a], Protocol.MCP, all_protocols=False) == [mcp_a]
        assert _select([mcp_b, mcp_a, a2a], Protocol.MCP, all_protocols=False) == [mcp_b]
        assert _select([mcp_b, a2a, mcp_a], Protocol.A2A, all_protocols=False) == [a2a]
        assert _select([a2a, mcp_b, mcp_a], Protocol.MCP, all_protocols=True) == [a2a, mcp_b]

    def test_all_protocols_keeps_one_per_protocol(self):
        a2a_backup = dns.rdata.from_text("IN", "SVCB", '5 backup.example.com. alpn="a2a"')
        picked = _select([a2a_backup, MCP, A2A], Protocol.MCP, all_protocols=True)
        assert picked == [A2A, MCP]


class TestQuerySingleAgentMultiProtocol:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("order", [[A2A, MCP], [MCP, A2A]])
    async def test_protocol_follows_request_not_rrset_order(self, order):
        mod, resolver = _patched({"concessions.example.com": order})
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            mcp = await _query_single_agent("example.com", "concessions", Protocol.MCP)
            a2a = await _query_single_agent("example.com", "concessions", Protocol.A2A)
        assert mcp is not None and mcp.protocol == Protocol.MCP
        assert mcp.target_host == "mcp.example.com"
        assert a2a is not None and a2a.protocol == Protocol.A2A
        assert a2a.target_host == "a2a.example.com"

    @pytest.mark.asyncio
    async def test_unpublished_protocol_strict_returns_none(self):
        mod, resolver = _patched({"concessions.example.com": [MCP, A2A]})
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            agent = await _query_single_agent(
                "example.com", "concessions", Protocol.HTTPS, strict_protocol=True
            )
        assert agent is None

    @pytest.mark.asyncio
    async def test_unpublished_protocol_returns_lowest_priority(self):
        # Backward compatible: the probe is a placeholder when the owner
        # has nothing for it, and the record's own protocol is reported.
        mod, resolver = _patched({"concessions.example.com": [MCP, A2A]})
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            agent = await _query_single_agent("example.com", "concessions", Protocol.HTTPS)
        assert agent is not None and agent.protocol == Protocol.A2A

    @pytest.mark.asyncio
    async def test_owner_agents_returns_every_protocol(self):
        mod, resolver = _patched({"concessions.example.com": [MCP, WEBMCP, A2A]})
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            agents = await _query_owner_agents("example.com", "concessions", Protocol.MCP)
        # webmcp is not a Protocol we model, so it reconciles to its alpn (https).
        assert [a.protocol for a in agents] == [Protocol.A2A, Protocol.MCP, Protocol.HTTPS]
        assert agents[2].bap == "webmcp"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "target", ["*.example.com.", "a\\.b.example.com.", "a\\032b.example.com."]
    )
    async def test_unusual_target_does_not_drop_sibling_agents(self, target):
        """One RR with a wildcard or an escaped label keeps the other agents."""
        odd = dns.rdata.from_text("IN", "SVCB", f'1 {target} alpn="a2a"')
        mod, resolver = _patched({"concessions.example.com": [odd, MCP]})
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            agents = await _query_owner_agents("example.com", "concessions", Protocol.MCP)
        assert ("mcp.example.com", Protocol.MCP) in [(a.target_host, a.protocol) for a in agents]

    @pytest.mark.asyncio
    async def test_alias_mode_followed_for_every_protocol(self):
        alias = dns.rdata.from_text("IN", "SVCB", "0 concessions.example.com.")
        mod, resolver = _patched({"c.example.com": [alias], "concessions.example.com": [MCP, A2A]})
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            agents = await _query_owner_agents("example.com", "c", Protocol.MCP)
        assert sorted(a.protocol.value for a in agents) == ["a2a", "mcp"]

    @pytest.mark.asyncio
    async def test_mixed_rrset_ignores_service_mode_beside_alias(self):
        # RFC 9460 §2.4.2: ServiceMode records in an RRset with an AliasMode
        # record must be ignored; only what the alias resolves to counts.
        alias = dns.rdata.from_text("IN", "SVCB", "0 canon.example.com.")
        local_a2a = dns.rdata.from_text("IN", "SVCB", '1 local.example.com. alpn="a2a"')
        mod, resolver = _patched({"c.example.com": [local_a2a, alias], "canon.example.com": [MCP]})
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            agents = await _query_owner_agents("example.com", "c", Protocol.MCP)
            a2a = await _query_single_agent("example.com", "c", Protocol.A2A, strict_protocol=True)
        assert [(a.protocol, a.target_host) for a in agents] == [(Protocol.MCP, "mcp.example.com")]
        assert a2a is None

    @pytest.mark.asyncio
    async def test_alias_mode_root_target_is_unavailable(self):
        alias = dns.rdata.from_text("IN", "SVCB", "0 .")
        mod, resolver = _patched({"c.example.com": [alias, A2A]})
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            agents = await _query_owner_agents("example.com", "c", Protocol.MCP)
        assert agents == []

    @pytest.mark.asyncio
    async def test_root_target_per_protocol_resolves_to_owner(self):
        mcp_root = dns.rdata.from_text("IN", "SVCB", '1 . alpn="mcp" port=8443')
        mod, resolver = _patched({"concessions.example.com": [mcp_root, A2A]})
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            agents = await _query_owner_agents("example.com", "concessions", Protocol.MCP)
        hosts = {a.protocol: (a.target_host, a.port) for a in agents}
        assert hosts[Protocol.MCP] == ("concessions.example.com", 8443)
        assert hosts[Protocol.A2A] == ("a2a.example.com", 443)

    @pytest.mark.asyncio
    async def test_root_target_behind_alias_resolves_to_alias_owner(self):
        alias = dns.rdata.from_text("IN", "SVCB", "0 canon.example.net.")
        mcp_root = dns.rdata.from_text("IN", "SVCB", '1 . alpn="mcp"')
        a2a_root = dns.rdata.from_text("IN", "SVCB", '2 . alpn="a2a"')
        mod, resolver = _patched(
            {"c.example.com": [alias], "canon.example.net": [a2a_root, mcp_root]}
        )
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            agents = await _query_owner_agents("example.com", "c", Protocol.MCP)
        assert {a.target_host for a in agents} == {"canon.example.net"}
        assert [a.protocol for a in agents] == [Protocol.MCP, Protocol.A2A]

    @pytest.mark.asyncio
    async def test_cap_sha256_refusal_drops_only_that_protocol(self):
        from dns_aid.core.cap_fetcher import CapDigestMismatchError

        pinned_mcp = dns.rdata.from_text(
            "IN",
            "SVCB",
            '1 mcp.example.com. alpn="mcp" key65400="https://mcp.example.com/cap.json" '
            'key65401="d3JvbmdfZGlnZXN0X3dyb25nX2RpZ2VzdF93cm9uZ19kaWc"',
        )

        async def fetch(url, expected_sha256=None):
            raise CapDigestMismatchError(url, expected_sha256 or "", "actual")

        mod, resolver = _patched({"concessions.example.com": [pinned_mcp, A2A]})
        with (
            mod as mock_mod,
            patch("dns_aid.core.discoverer._query_capabilities", return_value=[]),
            patch("dns_aid.core.discoverer.fetch_cap_document", side_effect=fetch),
        ):
            mock_mod.Resolver.return_value = resolver
            agents = await _query_owner_agents("example.com", "concessions", Protocol.MCP)
            mcp = await _query_single_agent("example.com", "concessions", Protocol.MCP)
        assert [a.protocol for a in agents] == [Protocol.A2A]
        # The mcp record was refused; it must not be replaced by the a2a one.
        assert mcp is None


class TestZoneWalkMultiProtocol:
    @pytest.mark.asyncio
    async def test_one_record_per_protocol_even_if_index_names_one(self):
        mod, resolver = _patched({"concessions.example.com": [MCP, A2A]})
        with (
            mod as mock_mod,
            patch("dns_aid.core.discoverer._query_capabilities", return_value=[]),
            patch(
                "dns_aid.core.indexer.read_index_via_dns",
                AsyncMock(return_value=[IndexEntry(name="concessions", protocol="a2a")]),
            ),
        ):
            mock_mod.Resolver.return_value = resolver
            agents = await _discover_agents_in_zone("example.com")
            only_mcp = await _discover_agents_in_zone("example.com", Protocol.MCP)
            only_https = await _discover_agents_in_zone("example.com", Protocol.HTTPS)
        assert [a.protocol for a in agents] == [Protocol.A2A, Protocol.MCP]
        assert [a.protocol for a in only_mcp] == [Protocol.MCP]
        assert only_https == []

    @pytest.mark.asyncio
    async def test_index_listing_both_protocols_not_duplicated(self):
        mod, resolver = _patched({"concessions.example.com": [MCP, A2A]})
        with (
            mod as mock_mod,
            patch("dns_aid.core.discoverer._query_capabilities", return_value=[]),
            patch(
                "dns_aid.core.indexer.read_index_via_dns",
                AsyncMock(
                    return_value=[
                        IndexEntry(name="concessions", protocol="a2a"),
                        IndexEntry(name="concessions", protocol="mcp"),
                    ]
                ),
            ),
        ):
            mock_mod.Resolver.return_value = resolver
            agents = await _discover_agents_in_zone("example.com")
        assert sorted(a.protocol.value for a in agents) == ["a2a", "mcp"]

    @pytest.mark.asyncio
    async def test_discover_name_and_protocol(self):
        mod, resolver = _patched({"concessions.example.com": [A2A, MCP]})
        with mod as mock_mod, patch("dns_aid.core.discoverer._query_capabilities", return_value=[]):
            mock_mod.Resolver.return_value = resolver
            result = await discover(
                "example.com", protocol="mcp", name="concessions", enrich_endpoints=False
            )
        assert [a.protocol for a in result.agents] == [Protocol.MCP]
