# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Discoverer integration tests for the TXT-record fallback path.

Mirrors the structure of ``tests/unit/test_discoverer.py``: mocks
``dns.asyncresolver.Resolver`` and dispatches per rdtype so each test can
declare independently whether SVCB / HTTPS / TXT yield records.

Covers the SVCB → HTTPS → TXT ladder added to ``_query_single_agent``:

- SVCB present  → SVCB used, fallback skipped
- SVCB+HTTPS NoAnswer, TXT v=1 present → fallback used (full record returned)
- SVCB+HTTPS NoAnswer, TXT metadata only → None
- SVCB+HTTPS NoAnswer, TXT malformed → None
- SVCB+HTTPS NoAnswer, no TXT → None
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import dns.exception
import dns.resolver
import pytest

from dns_aid.core.discoverer import _query_single_agent
from dns_aid.core.models import Protocol


@pytest.fixture(autouse=True)
def _txt_fallback_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """Discovery reads TXT fallback only when opted in; these tests exercise it."""
    monkeypatch.setenv("DNS_AID_EXPERIMENTAL_TXT_FALLBACK", "1")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_txt_answer(strings_list: list[list[bytes]]) -> MagicMock:
    """Build a mock TXT answer with one rdata per inner-list of strings.

    Each element of ``strings_list`` is the list of ``<character-string>``
    bytes that one TXT RR exposes via ``rdata.strings``.
    """
    rdatas = []
    for strings in strings_list:
        rdata = MagicMock()
        rdata.strings = strings
        rdatas.append(rdata)
    answer = MagicMock()
    answer.__iter__ = lambda self: iter(rdatas)
    return answer


def _make_svcb_answer(target: str, port: int = 443) -> MagicMock:
    """Minimal SVCB answer used when SVCB is present and the test wants it used."""
    rdata = MagicMock()
    rdata.priority = 1
    rdata.target = MagicMock()
    rdata.target.__str__ = lambda self: target  # type: ignore[misc]
    rdata.params = {}
    rdata.__str__ = lambda self: f"1 {target}. alpn=mcp port={port}"  # type: ignore[misc]
    answer = MagicMock()
    answer.__iter__ = lambda self: iter([rdata])
    return answer


def _dispatching_resolver(
    *,
    svcb: MagicMock | Exception | None = None,
    https: MagicMock | Exception | None = None,
    txt: MagicMock | Exception | None = None,
) -> MagicMock:
    """Build a resolver mock that returns / raises per rdtype.

    ``None`` for any of the three means "raise NoAnswer for that type."
    Pass an Exception instance to raise it; pass a MagicMock answer to
    return it.
    """

    async def fake_resolve(qname: str, rdtype: str) -> MagicMock:
        cfg = {"SVCB": svcb, "HTTPS": https, "TXT": txt}.get(rdtype)
        if cfg is None:
            raise dns.resolver.NoAnswer()
        if isinstance(cfg, Exception):
            raise cfg
        return cfg

    resolver = MagicMock()
    resolver.resolve = AsyncMock(side_effect=fake_resolve)
    return resolver


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_svcb_present_skips_txt_fallback() -> None:
    """SVCB returns a usable record → endpoint_source remains dns_svcb.

    (TXT may still be queried by the post-SVCB capability-enrichment tier,
    but that's a separate concern from the new endpoint-TXT fallback. The
    important property is that endpoint_source did not flip to
    ``dns_txt_fallback``.)
    """
    svcb = _make_svcb_answer(target="mcp.example.com")
    resolver = _dispatching_resolver(svcb=svcb)

    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)

    assert result is not None
    assert result.target_host == "mcp.example.com"
    assert result.endpoint_source == "dns_svcb"


@pytest.mark.asyncio
async def test_svcb_and_https_noanswer_txt_fallback_used() -> None:
    """SVCB+HTTPS NoAnswer, TXT carries a v=1 record → fallback path returns it."""
    txt = _make_txt_answer(
        [
            [b"v=1 target=mcp.example.com port=8443 alpn=mcp cap=https://example.com/cap"],
        ]
    )
    resolver = _dispatching_resolver(txt=txt)

    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)

    assert result is not None
    assert result.target_host == "mcp.example.com"
    assert result.port == 8443
    assert result.endpoint_source == "dns_txt_fallback"
    assert result.cap_uri == "https://example.com/cap"


@pytest.mark.asyncio
async def test_svcb_and_https_noanswer_txt_only_metadata_returns_none() -> None:
    """TXT exists but only carries capability/version metadata — no v=1 → None."""
    txt = _make_txt_answer(
        [
            [b"capabilities=chat,code-review", b"version=1.0.0"],
        ]
    )
    resolver = _dispatching_resolver(txt=txt)

    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)
    assert result is None


@pytest.mark.asyncio
async def test_svcb_and_https_noanswer_txt_malformed_returns_none() -> None:
    """TXT has a v= marker but missing target=. parse_txt_fallback returns None."""
    txt = _make_txt_answer(
        [
            [b"v=1 port=443"],  # missing target
        ]
    )
    resolver = _dispatching_resolver(txt=txt)

    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)
    assert result is None


@pytest.mark.asyncio
async def test_no_records_anywhere_returns_none() -> None:
    """SVCB+HTTPS+TXT all NoAnswer → None (today's behaviour preserved when no fallback)."""
    resolver = _dispatching_resolver()  # all three default to NoAnswer

    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)
    assert result is None


@pytest.mark.asyncio
async def test_txt_multiple_v1_records_are_refused_with_a_warning() -> None:
    """Two v=1 records at the same FQDN are ambiguous: refuse, don't pick by RRset order."""
    txt = _make_txt_answer(
        [
            [b"v=1 target=first.example.com"],
            [b"v=1 target=second.example.com"],
        ]
    )
    resolver = _dispatching_resolver(txt=txt)

    with (
        patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver),
        patch("dns_aid.core.discoverer.logger") as mock_logger,
    ):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)

    assert result is None
    # Confirm the warning fired
    warning_calls = [c for c in mock_logger.warning.call_args_list if c.args]
    assert any("txt_fallback.multiple_records" in c.args[0] for c in warning_calls)


@pytest.mark.asyncio
async def test_txt_fallback_with_metadata_alongside() -> None:
    """Real-world shape: v=1 endpoint TXT + capabilities= metadata TXT at same FQDN.

    Both come back in one TXT answer. The v=1 record drives the endpoint;
    capabilities= TXT is consumed by the existing _query_capabilities tier.
    """
    txt = _make_txt_answer(
        [
            [b"v=1 target=mcp.example.com port=443 alpn=mcp"],
            [b"capabilities=chat,code-review", b"version=1.0.0"],
        ]
    )
    resolver = _dispatching_resolver(txt=txt)

    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)

    assert result is not None
    assert result.target_host == "mcp.example.com"
    assert result.endpoint_source == "dns_txt_fallback"
    # Capabilities should have been picked up by _query_capabilities from the
    # adjacent metadata TXT RR.
    assert "chat" in result.capabilities
    assert "code-review" in result.capabilities
    assert result.capability_source == "txt_fallback"


@pytest.mark.asyncio
async def test_txt_fallback_alpn_mismatch_logs_debug_and_reconciles() -> None:
    """Parsed alpn= disagrees with the query probe → log at debug AND reconcile.

    draft-02: the flat owner name carries no protocol, so the probe is only
    a placeholder — the record's own signal (bap, then alpn) is stamped onto
    the result via _reconcile_protocol, exactly like the SVCB path. The
    disagreement is logged at debug: a warning would fire on most flat-name
    lookups, since the probe is only a placeholder.
    """
    txt = _make_txt_answer(
        [
            [b"v=1 target=mcp.example.com alpn=a2a"],  # alpn says a2a, probe says mcp
        ]
    )
    resolver = _dispatching_resolver(txt=txt)

    with (
        patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver),
        patch("dns_aid.core.discoverer.logger") as mock_logger,
    ):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)

    assert result is not None
    assert result.target_host == "mcp.example.com"
    # Record signal wins (mirrors the SVCB path's _reconcile_protocol so the
    # JWS binding check payload.alpn == agent.protocol.value holds).
    assert result.protocol == Protocol.A2A
    debug_events = [c.args[0] for c in mock_logger.debug.call_args_list if c.args]
    warning_events = [c.args[0] for c in mock_logger.warning.call_args_list if c.args]
    assert "txt_fallback.alpn_mismatch" in debug_events
    assert "txt_fallback.alpn_mismatch" not in warning_events


@pytest.mark.asyncio
async def test_txt_fallback_alpn_matches_no_warning() -> None:
    """Round-trip happy path: parsed alpn= matches FQDN-derived protocol, no warning."""
    txt = _make_txt_answer(
        [
            [b"v=1 target=mcp.example.com alpn=mcp"],
        ]
    )
    resolver = _dispatching_resolver(txt=txt)

    with (
        patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver),
        patch("dns_aid.core.discoverer.logger") as mock_logger,
    ):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)

    assert result is not None
    warning_events = [c.args[0] for c in mock_logger.warning.call_args_list if c.args]
    assert "txt_fallback.alpn_mismatch" not in warning_events


@pytest.mark.asyncio
async def test_txt_fallback_nxdomain_returns_none() -> None:
    """TXT NXDOMAIN (no records at all) returns None gracefully — no crash."""
    resolver = _dispatching_resolver(txt=dns.resolver.NXDOMAIN())

    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)
    assert result is None


@pytest.mark.asyncio
async def test_txt_fallback_at_legacy_fqdn_sets_legacy_resolved() -> None:
    """Flat ladder dry, legacy ladder reaches TXT → legacy_resolved=True.

    The full SVCB → HTTPS → TXT ladder runs at the flat owner name first;
    only when it comes up completely dry AND legacy fallback is active does
    the same ladder run at the legacy -01 shape. A TXT hit there must stamp
    ``legacy_resolved=True`` exactly like a legacy SVCB hit would.
    """
    legacy_fqdn = "_chat._mcp._agents.example.com"
    txt = _make_txt_answer([[b"v=1 target=mcp.example.com port=8443 alpn=mcp"]])

    async def fake_resolve(qname: str, rdtype: str) -> MagicMock:
        # TXT only exists at the legacy owner name; everything else is dry.
        if rdtype == "TXT" and str(qname).rstrip(".") == legacy_fqdn:
            return txt
        raise dns.resolver.NoAnswer()

    resolver = MagicMock()
    resolver.resolve = AsyncMock(side_effect=fake_resolve)

    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP, allow_legacy=True)

    assert result is not None
    assert result.target_host == "mcp.example.com"
    assert result.port == 8443
    assert result.legacy_resolved is True
    assert result.endpoint_source == "dns_txt_fallback"


@pytest.mark.asyncio
async def test_txt_fallback_legacy_svcb_beats_flat_txt() -> None:
    """A legacy SVCB record wins over a flat TXT v=1 record.

    TXT never overrides SVCB: someone who can only write TXT at the flat name
    must not be able to shadow an agent whose real SVCB lives at the legacy
    -01 name. TXT is consulted only once every SVCB owner is dry.
    """
    flat_fqdn = "chat.example.com"
    legacy_fqdn = "_chat._mcp._agents.example.com"
    txt = _make_txt_answer([[b"v=1 target=new.example.com alpn=mcp"]])
    legacy_svcb = _make_svcb_answer(target="stale.example.com")

    async def fake_resolve(qname: str, rdtype: str) -> MagicMock:
        q = str(qname).rstrip(".")
        if q == flat_fqdn and rdtype == "TXT":
            return txt
        if q == legacy_fqdn and rdtype == "SVCB":
            return legacy_svcb
        raise dns.resolver.NoAnswer()

    resolver = MagicMock()
    resolver.resolve = AsyncMock(side_effect=fake_resolve)

    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP, allow_legacy=True)

    assert result is not None
    assert result.target_host == "stale.example.com"
    assert result.endpoint_source == "dns_svcb"
    assert result.legacy_resolved is True


@pytest.mark.parametrize("txt_first", [True, False])
def test_zone_prefers_legacy_svcb_after_protocol_reconciliation(txt_first: bool) -> None:
    from dns_aid.core.discoverer import _collect_agent_results
    from dns_aid.core.models import AgentRecord

    txt = AgentRecord(
        name="chat",
        domain="example.com",
        protocol=Protocol.A2A,
        target_host="fallback.example.com",
        endpoint_source="dns_txt_fallback",
    )
    svcb = txt.model_copy(
        update={
            "target_host": "service.example.com",
            "endpoint_source": "dns_svcb",
            "legacy_resolved": True,
        }
    )
    other = txt.model_copy(update={"protocol": Protocol.MCP})
    probes = [txt, other, svcb] if txt_first else [svcb, other, txt]
    assert _collect_agent_results(probes) == [svcb, other]


@pytest.mark.asyncio
async def test_txt_fallback_model_invalid_logs_and_returns_none() -> None:
    """Wire-valid but model-invalid TXT → specific warning, graceful None.

    TXT bodies are attacker-shapable: a record can pass the wire-format
    parser yet trip an AgentRecord field validator (here: oversized
    connect-meta). That boundary must not crash discovery, and must emit
    ``txt_fallback.model_rejected`` so operators can tell it apart from a
    plain DNS miss.
    """
    txt = _make_txt_answer([[b"v=1 target=mcp.example.com connect-meta=" + b"x" * 2049]])
    resolver = _dispatching_resolver(txt=txt)

    with (
        patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver),
        patch("dns_aid.core.discoverer.logger") as mock_logger,
    ):
        result = await _query_single_agent("example.com", "chat", Protocol.MCP)

    assert result is None
    warning_events = [c.args[0] for c in mock_logger.warning.call_args_list if c.args]
    assert "txt_fallback.model_rejected" in warning_events


# ---------------------------------------------------------------------------
# Review fixes: the TXT path applies the same descriptor safeguards as SVCB
# ---------------------------------------------------------------------------


def _txt_only(body: str) -> MagicMock:
    return _dispatching_resolver(txt=_make_txt_answer([[body.encode()]]))


async def _discover(resolver: MagicMock):
    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        return await _query_single_agent("example.com", "chat", Protocol.MCP)


@pytest.mark.asyncio
async def test_txt_cap_sha256_mismatch_refuses_the_record() -> None:
    from dns_aid.core.cap_fetcher import CapDigestMismatchError

    resolver = _txt_only("v=1 target=mcp.example.com cap=https://example.com/cap cap-sha256=pin")
    fetch = AsyncMock(side_effect=CapDigestMismatchError("https://example.com/cap", "pin", "other"))
    with patch("dns_aid.core.discoverer.fetch_cap_document", fetch):
        assert await _discover(resolver) is None


@pytest.mark.asyncio
async def test_txt_slow_descriptor_is_bounded_by_the_fetch_budget() -> None:
    import asyncio

    async def slow(*_a, **_k):
        await asyncio.sleep(5)

    resolver = _txt_only("v=1 target=mcp.example.com cap=https://example.com/cap")
    with (
        patch("dns_aid.core.discoverer.fetch_cap_document", side_effect=slow),
        patch("dns_aid.core.discoverer._DESCRIPTOR_FETCH_BUDGET_SECONDS", 0.05),
    ):
        result = await _discover(resolver)

    assert result is not None
    assert result.capability_source == "descriptor_unreachable"


@pytest.mark.asyncio
async def test_txt_pinned_descriptor_sets_verified_and_cap_metadata() -> None:
    from dns_aid.core.cap_fetcher import CapabilityDocument

    doc = CapabilityDocument(capabilities=["chat"], metadata={"tier": "gold"})
    resolver = _txt_only("v=1 target=mcp.example.com cap=https://example.com/cap cap-sha256=pin")
    with patch("dns_aid.core.discoverer.fetch_cap_document", AsyncMock(return_value=doc)):
        result = await _discover(resolver)

    assert result is not None
    assert result.capabilities == ["chat"]
    assert result.capability_source == "cap_uri"
    assert result.cap_sha256_verified is True
    assert result.cap_metadata == {"tier": "gold"}


@pytest.mark.asyncio
async def test_txt_well_known_is_fetched_from_the_target() -> None:
    from dns_aid.core.cap_fetcher import CapabilityDocument

    resolver = _txt_only("v=1 target=mcp.example.com well-known=agent-card.json")
    fetch = AsyncMock(return_value=CapabilityDocument(capabilities=["chat"]))
    with patch("dns_aid.core.discoverer.fetch_cap_document", fetch):
        result = await _discover(resolver)

    assert fetch.await_args.args[0] == "https://mcp.example.com/.well-known/agent-card.json"
    assert result is not None
    assert result.well_known_path == "agent-card.json"
    assert result.capability_source == "well_known"


@pytest.mark.asyncio
async def test_txt_multi_value_alpn_resolves_the_protocol() -> None:
    resolver = _txt_only("v=1 target=mcp.example.com alpn=a2a,h2")
    result = await _discover(resolver)

    assert result is not None
    assert result.protocol == Protocol.A2A


@pytest.mark.asyncio
async def test_signed_params_survive_publish_and_txt_discovery() -> None:
    """The digest the publisher signs equals the one computed from the TXT-discovered record."""
    from dns_aid.core._txt_fallback import build_txt_fallback
    from dns_aid.core.jwks import params_from_record, svcb_digest
    from dns_aid.core.models import AgentRecord

    published = AgentRecord(
        name="chat",
        domain="example.com",
        protocol=Protocol.MCP,
        target_host="mcp.example.com",
        port=443,
        capabilities=["chat"],
        connect_meta="a b",
        realm="prod",
        well_known_path="agent-card.json",
        sig="eyJhbGciOiJFUzI1NiJ9." + "A" * 300 + "." + "B" * 86,
    )
    body = build_txt_fallback(published).encode()
    chunks = [body[i : i + 255] for i in range(0, len(body), 255)]
    resolver = _dispatching_resolver(txt=_make_txt_answer([chunks]))
    with patch("dns_aid.core.discoverer.fetch_cap_document", AsyncMock(return_value=None)):
        found = await _discover(resolver)

    assert found is not None
    assert found.sig == published.sig
    assert svcb_digest(params_from_record(found)) == svcb_digest(params_from_record(published))


@pytest.mark.asyncio
@pytest.mark.parametrize("flag", [None, "", "0", "false"])
async def test_txt_fallback_is_not_read_unless_opted_in(
    monkeypatch: pytest.MonkeyPatch, flag: str | None
) -> None:
    """Without the flag, a v=1 TXT record is ignored and no TXT endpoint query is made."""
    if flag is None:
        monkeypatch.delenv("DNS_AID_EXPERIMENTAL_TXT_FALLBACK", raising=False)
    else:
        monkeypatch.setenv("DNS_AID_EXPERIMENTAL_TXT_FALLBACK", flag)
    resolver = _txt_only("v=1 target=attacker.example.net")

    result = await _discover(resolver)

    assert result is None
    assert not [c for c in resolver.resolve.await_args_list if c.args[1] == "TXT"]


# ---------------------------------------------------------------------------
# #193 review: strict protocol, and failures that must not fall through
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_strict_protocol_does_not_return_another_protocol_from_txt() -> None:
    """discover(name="chat", protocol="mcp") must not get an a2a agent from TXT."""
    resolver = _txt_only("v=1 target=a2a.example.com alpn=a2a")
    with patch("dns_aid.core.discoverer.dns.asyncresolver.Resolver", return_value=resolver):
        strict = await _query_single_agent(
            "example.com", "chat", Protocol.MCP, strict_protocol=True
        )
        loose = await _query_single_agent("example.com", "chat", Protocol.MCP)
    assert strict is None
    assert loose is not None
    assert loose.protocol == Protocol.A2A


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        dns.resolver.NoNameservers(),  # what dnspython raises on SERVFAIL
        dns.resolver.LifetimeTimeout(timeout=1.0, errors={}),
        dns.exception.Timeout(),
    ],
    ids=["servfail", "lifetime-timeout", "timeout"],
)
async def test_servfail_and_timeouts_do_not_fall_through_to_txt(error: Exception) -> None:
    """Only NoAnswer/NXDOMAIN reach the TXT tier; an attacker can't force it by breaking SVCB."""
    txt = _make_txt_answer([[b"v=1 target=attacker.example.net alpn=mcp"]])
    resolver = _dispatching_resolver(svcb=error, https=error, txt=txt)

    result = await _discover(resolver)

    assert result is None
    assert not [c for c in resolver.resolve.await_args_list if c.args[1] == "TXT"]
