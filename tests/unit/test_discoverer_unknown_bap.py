# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""A record whose ``bap`` names only unmodeled protocols is not relabelled.

``bap=foo`` with ``alpn="h2"`` states a protocol we do not speak. It must
not match a protocol filter, and it must not be labelled with the probe.
A record with no ``bap`` at all keeps the probe fallback.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import dns.name
import dns.rdata
import dns.resolver
import pytest

from dns_aid.core.discoverer import (
    _explicit_protocol,
    _process_http_agent,
    _query_owner_agents,
    _query_single_agent,
    _select_service_rdatas,
)
from dns_aid.core.http_index import HttpIndexAgent
from dns_aid.core.models import Protocol

ALL = list(Protocol)


def _svcb(text: str):
    return dns.rdata.from_text("IN", "SVCB", text)


UNKNOWN_BAP = _svcb('1 chat.example.com. alpn="h2" port=443 key65402="foo"')
HTTP_BAP = _svcb('1 chat.example.com. alpn="h2" port=443 key65402="http"')
NO_BAP = _svcb('1 chat.example.com. alpn="h2" port=443')
MIXED_BAP = _svcb('1 chat.example.com. alpn="h2" port=443 key65402="webmcp,mcp"')
UNKNOWN_BAP_MODELED_ALPN = _svcb('1 chat.example.com. alpn="a2a" port=443 key65402="foo"')
A2A = _svcb('2 a2a.example.com. alpn="a2a" port=443')


def _select(rdatas, protocol, **kwargs):
    pairs = [("chat.example.com", r) for r in rdatas]
    return [r for _o, r in _select_service_rdatas(pairs, protocol, **kwargs)]


class _Answer(list):
    canonical_name: dns.name.Name


def _patched(rdatas: list):
    async def resolve(qname, rdtype, *args, **kwargs):
        name = str(qname).rstrip(".")
        if rdtype == "SVCB" and name == "chat.example.com":
            answer = _Answer(rdatas)
            answer.canonical_name = dns.name.from_text(name)
            return answer
        raise dns.resolver.NoAnswer()

    resolver = MagicMock()
    resolver.resolve = AsyncMock(side_effect=resolve)
    return resolver


async def _single(rdatas, protocol, **kwargs):
    resolver = _patched(rdatas)
    with (
        patch("dns_aid.core.discoverer.dns.asyncresolver") as mod,
        patch("dns_aid.core.discoverer._query_capabilities", return_value=[]),
    ):
        mod.Resolver.return_value = resolver
        return await _query_single_agent("example.com", "chat", protocol, **kwargs)


async def _owner(rdatas, protocol):
    resolver = _patched(rdatas)
    with (
        patch("dns_aid.core.discoverer.dns.asyncresolver") as mod,
        patch("dns_aid.core.discoverer._query_capabilities", return_value=[]),
    ):
        mod.Resolver.return_value = resolver
        return await _query_owner_agents("example.com", "chat", protocol)


class TestSelection:
    @pytest.mark.parametrize("protocol", ALL)
    @pytest.mark.parametrize("record", [UNKNOWN_BAP, HTTP_BAP])
    @pytest.mark.parametrize("strict", [True, False])
    def test_unknown_bap_never_selected(self, protocol, record, strict):
        assert _select([record], protocol, all_protocols=False, strict_protocol=strict) == []
        assert _select([record], protocol, all_protocols=True) == []

    @pytest.mark.parametrize("protocol", ALL)
    def test_unknown_bap_does_not_shadow_a_real_record(self, protocol):
        assert _select([UNKNOWN_BAP, A2A], protocol, all_protocols=True) == [A2A]

    @pytest.mark.parametrize("protocol", ALL)
    def test_no_bap_keeps_fallback(self, protocol):
        assert _select([NO_BAP], protocol, all_protocols=False, strict_protocol=True) == [NO_BAP]

    def test_mixed_bap_matches_modeled_token(self):
        assert _explicit_protocol("webmcp,mcp", ["h2"]) == Protocol.MCP
        assert _select([MIXED_BAP], Protocol.MCP, all_protocols=False, strict_protocol=True) == [
            MIXED_BAP
        ]
        assert _select([MIXED_BAP], Protocol.A2A, all_protocols=False, strict_protocol=True) == []


class TestQuery:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("protocol", ALL)
    @pytest.mark.parametrize("strict", [True, False])
    async def test_unknown_bap_returns_no_agent(self, protocol, strict):
        assert await _single([UNKNOWN_BAP], protocol, strict_protocol=strict) is None
        assert await _owner([UNKNOWN_BAP], protocol) == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("protocol", ALL)
    async def test_no_bap_labelled_with_probe(self, protocol):
        agent = await _single([NO_BAP], protocol, strict_protocol=True)
        assert agent is not None and agent.protocol == protocol

    @pytest.mark.asyncio
    @pytest.mark.parametrize("protocol", ALL)
    async def test_alpn_only_record_reports_its_alpn(self, protocol):
        agent = await _single([A2A], protocol)
        assert agent is not None and agent.protocol == Protocol.A2A
        strict = await _single([A2A], protocol, strict_protocol=True)
        assert (strict is not None) == (protocol == Protocol.A2A)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("protocol", ALL)
    async def test_unknown_bap_with_modeled_alpn_uses_alpn(self, protocol):
        agent = await _single([UNKNOWN_BAP_MODELED_ALPN], protocol)
        assert agent is not None and agent.protocol == Protocol.A2A

    @pytest.mark.asyncio
    @pytest.mark.parametrize("protocol", ALL)
    async def test_mixed_bap(self, protocol):
        agent = await _single([MIXED_BAP], protocol, strict_protocol=True)
        if protocol == Protocol.MCP:
            assert agent is not None and agent.protocol == Protocol.MCP
            assert agent.bap == "webmcp"
        else:
            assert agent is None


class TestHttpIndexDeclared:
    @staticmethod
    async def _process(rdatas, declared, protocol):
        http_agent = HttpIndexAgent(name="chat", fqdn="chat.example.com", protocols=declared)
        resolver = _patched(rdatas)
        with (
            patch("dns_aid.core.discoverer.dns.asyncresolver") as mod,
            patch("dns_aid.core.discoverer._query_capabilities", return_value=[]),
        ):
            mod.Resolver.return_value = resolver
            return await _process_http_agent(http_agent, "example.com", protocol, None)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("declared", ALL)
    async def test_unnamed_record_takes_declared_protocol(self, declared):
        agent = await self._process([NO_BAP], [declared.value], None)
        assert agent is not None and agent.protocol == declared

    @pytest.mark.asyncio
    @pytest.mark.parametrize("declared", ALL)
    @pytest.mark.parametrize("filtered", [True, False])
    async def test_unknown_bap_not_relabelled_as_declared(self, declared, filtered):
        protocol = declared if filtered else None
        assert await self._process([UNKNOWN_BAP], [declared.value], protocol) is None
