# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""``fetch_descriptors=`` and ``probe_endpoint=``: lookups that open no HTTPS or endpoint connection."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import dns.rdata
import dns.resolver
import pytest

from dns_aid.core import validator
from dns_aid.core.cap_fetcher import (
    cap_digest,
    descriptor_fetch_enabled,
    descriptor_fetching,
    fetch_cap_document,
)
from dns_aid.core.discoverer import discover_at_fqdn
from dns_aid.core.models import DNSSECDetail, TLSDetail

BODY = b'{"name": "transport", "skills": []}'
DIGEST = cap_digest(BODY)
CAP = "https://transport.example.com/.well-known/agent-card.json"
PINNED = f'1 transport.example.com. alpn="mcp" port=443 key65400="{CAP}" key65401="{DIGEST}"'
UNPINNED = '1 transport.example.com. alpn="mcp" port=443'


class TestDescriptorFetchContext:
    def test_default_enabled_and_scoped(self):
        assert descriptor_fetch_enabled()
        with descriptor_fetching(False):
            assert not descriptor_fetch_enabled()
        assert descriptor_fetch_enabled()

    @pytest.mark.asyncio
    async def test_fetch_cap_document_opens_no_connection_when_disabled(self):
        guard = AsyncMock()
        fetch = AsyncMock(return_value=BODY)
        with (
            patch("dns_aid.utils.url_safety.validate_fetch_url_async", guard),
            patch("dns_aid.utils.url_safety.safe_fetch_bytes", fetch),
            descriptor_fetching(False),
        ):
            assert await fetch_cap_document(CAP, expected_sha256=DIGEST) is None
        guard.assert_not_awaited()
        fetch.assert_not_awaited()


def _resolver(texts: list[str]) -> MagicMock:
    async def resolve(qname: str, rdtype: str):
        if rdtype != "SVCB":
            raise dns.resolver.NoAnswer()
        return [dns.rdata.from_text("IN", "SVCB", t) for t in texts]

    resolver = MagicMock()
    resolver.resolve = AsyncMock(side_effect=resolve)
    return resolver


class TestDiscoverAtFqdn:
    @pytest.mark.asyncio
    async def test_no_descriptor_fetch(self):
        fetch = AsyncMock(return_value=None)
        with (
            patch(
                "dns_aid.core.discoverer.dns.asyncresolver.Resolver",
                return_value=_resolver([PINNED]),
            ),
            patch("dns_aid.core.discoverer.fetch_cap_document", fetch),
        ):
            agent = await discover_at_fqdn("transport.example.com", fetch_descriptors=False)
        assert agent is not None
        assert agent.capability_source == "descriptor_not_fetched"
        fetch.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_default_still_fetches(self):
        fetch = AsyncMock(return_value=None)
        with (
            patch(
                "dns_aid.core.discoverer.dns.asyncresolver.Resolver",
                return_value=_resolver([PINNED]),
            ),
            patch("dns_aid.core.discoverer.fetch_cap_document", fetch),
        ):
            agent = await discover_at_fqdn("transport.example.com")
        assert agent is not None
        fetch.assert_awaited()

    @pytest.mark.asyncio
    async def test_switch_does_not_leak_out_of_the_call(self):
        with (
            patch(
                "dns_aid.core.discoverer.dns.asyncresolver.Resolver",
                return_value=_resolver([PINNED]),
            ),
            patch("dns_aid.core.discoverer.fetch_cap_document", AsyncMock(return_value=None)),
        ):
            await discover_at_fqdn("transport.example.com", fetch_descriptors=False)
        assert descriptor_fetch_enabled()


async def _verify(svcb: str, **kwargs):
    resolver = MagicMock()
    resolver.resolve = AsyncMock(return_value=[dns.rdata.from_text("IN", "SVCB", svcb)])
    endpoint = AsyncMock(return_value={"reachable": True, "latency_ms": 1.0})
    tls = AsyncMock(return_value=TLSDetail())
    pins = AsyncMock(return_value=("match", "ok"))
    with (
        patch("dns_aid.core.validator.make_resolver", return_value=resolver),
        patch.object(
            validator,
            "_check_dnssec_detail",
            AsyncMock(return_value=DNSSECDetail(validated=True)),
        ),
        patch.object(validator, "_check_dane", AsyncMock(return_value=None)),
        patch.object(validator, "_check_endpoint", endpoint),
        patch.object(validator, "_check_tls", tls),
        patch.object(validator, "_check_cap_pins", pins),
    ):
        result = await validator.verify("transport.example.com", **kwargs)
    return result, endpoint, tls, pins


class TestVerify:
    @pytest.mark.asyncio
    async def test_default_probes_and_fetches(self):
        result, endpoint, tls, pins = await _verify(PINNED)
        endpoint.assert_awaited_once()
        tls.assert_awaited_once()
        pins.assert_awaited_once()
        assert result.endpoint_probed is True
        assert result.endpoint_reachable is True

    @pytest.mark.asyncio
    async def test_probe_endpoint_false_makes_no_endpoint_connection(self):
        result, endpoint, tls, _ = await _verify(PINNED, probe_endpoint=False)
        endpoint.assert_not_awaited()
        tls.assert_not_awaited()
        assert result.endpoint_probed is False
        assert result.endpoint_reachable is False
        # record 20 + SVCB 20 + DNSSEC 30; the endpoint's 15 are not awarded.
        assert result.security_score == 70

    @pytest.mark.asyncio
    async def test_fetch_descriptors_false_reports_a_pin_as_unverified(self):
        result, _, _, pins = await _verify(PINNED, fetch_descriptors=False)
        pins.assert_not_awaited()
        assert result.cap_sha256_status == "unverified"
        assert "not fetched" in result.cap_sha256_note

    @pytest.mark.asyncio
    async def test_fetch_descriptors_false_without_a_pin_is_absent(self):
        result, _, _, pins = await _verify(UNPINNED, fetch_descriptors=False)
        pins.assert_not_awaited()
        assert result.cap_sha256_status == "absent"

    @pytest.mark.asyncio
    async def test_dane_cert_check_needs_the_probe(self):
        with pytest.raises(ValueError, match="probe_endpoint"):
            await validator.verify(
                "transport.example.com", verify_dane_cert=True, probe_endpoint=False
            )
