# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""RFC 9460 §2.5.2: a ServiceMode TargetName of "." means the owner name.

§2.5.1: an AliasMode TargetName of "." means the service is unavailable.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import dns.name
import dns.rdata
import dns.resolver
import pytest

from dns_aid.core.discoverer import _query_single_agent
from dns_aid.core.models import Protocol


class _Answer(list):
    """List of rdatas with ``canonical_name``, like ``dns.resolver.Answer``."""

    canonical_name: dns.name.Name


def _resolver(
    records: dict[tuple[str, str], list[str]],
    cnames: dict[str, str] | None = None,
) -> MagicMock:
    """Stub resolver. ``cnames`` maps a queried name to the CNAME target it ends at."""
    cnames = cnames or {}

    async def resolve(qname: str, rdtype: str):
        queried = qname.rstrip(".").lower()
        owner = cnames.get(queried, queried)
        texts = records.get((owner, rdtype))
        if not texts:
            raise dns.resolver.NoAnswer()
        answer = _Answer(dns.rdata.from_text("IN", rdtype, t) for t in texts)
        answer.canonical_name = dns.name.from_text(owner)
        return answer

    resolver = MagicMock()
    resolver.resolve = AsyncMock(side_effect=resolve)
    return resolver


async def _query(resolver: MagicMock):
    with (
        patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver),
        patch("dns_aid.core.discoverer.fetch_cap_document", AsyncMock(return_value=None)),
    ):
        return await _query_single_agent("example.com", "site", Protocol.MCP)


@pytest.mark.asyncio
async def test_root_target_resolves_to_the_owner() -> None:
    resolver = _resolver({("site.example.com", "SVCB"): ['1 . alpn="mcp" port=443']})

    agent = await _query(resolver)

    assert agent is not None
    assert agent.target_host == "site.example.com"
    assert agent.endpoint_url == "https://site.example.com:443"


@pytest.mark.asyncio
async def test_root_target_after_alias_resolves_to_the_alias_target() -> None:
    """The owner of the ServiceMode record is the alias target, not the queried name."""
    resolver = _resolver(
        {
            ("site.example.com", "SVCB"): ["0 web.example.net."],
            ("web.example.net", "SVCB"): ['1 . alpn="mcp" port=8443'],
        }
    )

    agent = await _query(resolver)

    assert agent is not None
    assert agent.target_host == "web.example.net"
    assert agent.port == 8443


@pytest.mark.asyncio
async def test_explicit_target_is_unchanged() -> None:
    resolver = _resolver({("site.example.com", "SVCB"): ['1 mcp.example.com. alpn="mcp"']})

    agent = await _query(resolver)

    assert agent is not None
    assert agent.target_host == "mcp.example.com"


@pytest.mark.asyncio
async def test_root_target_behind_cname_resolves_to_the_cname_target() -> None:
    """The record's owner is where the CNAME chain ends, not the queried name."""
    resolver = _resolver(
        {("real.provider.example", "SVCB"): ['1 . alpn="mcp" port=443']},
        cnames={"site.example.com": "real.provider.example"},
    )

    agent = await _query(resolver)

    assert agent is not None
    assert agent.target_host == "real.provider.example"


@pytest.mark.asyncio
async def test_rfc9460_2_5_2_example_alias_then_cname() -> None:
    """RFC 9460 §2.5.2: alias to svc.example.net, CNAME to svc2, "." there means svc2."""
    resolver = _resolver(
        {
            ("site.example.com", "SVCB"): ["0 svc.example.net."],
            ("svc2.example.net", "SVCB"): ['1 . alpn="mcp" port=8002'],
        },
        cnames={"svc.example.net": "svc2.example.net"},
    )

    agent = await _query(resolver)

    assert agent is not None
    assert agent.target_host == "svc2.example.net"
    assert agent.port == 8002


@pytest.mark.asyncio
async def test_alias_mode_root_target_is_not_an_agent() -> None:
    """``0 .`` says the service is unavailable; it must not become a record at the owner."""
    resolver = _resolver({("site.example.com", "SVCB"): ["0 ."]})

    assert await _query(resolver) is None
