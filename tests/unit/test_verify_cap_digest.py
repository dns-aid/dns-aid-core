# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""verify() compares cap-sha256 with the descriptor actually served."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import urlparse

import dns.message
import dns.rdata
import dns.resolver
import dns.rrset
import httpx
import pytest

from dns_aid.core import validator
from dns_aid.core.cap_fetcher import (
    CapDigestMismatchError,
    cap_digest,
    check_cap_digest,
    descriptor_url,
    fetch_cap_document,
)
from dns_aid.core.models import DNSSECDetail, TLSDetail, VerifyResult
from dns_aid.utils.url_safety import UnsafeURLError

BODY = b'{"name": "transport", "skills": []}'
DIGEST = cap_digest(BODY)
CAP = "https://transport.example.com/.well-known/agent-card.json"


class TestHelpers:
    def test_cap_digest_is_unpadded_base64url(self):
        assert "=" not in DIGEST and len(DIGEST) == 43

    def test_descriptor_url_precedence(self):
        assert descriptor_url(CAP, "other.json", "h.example.com") == CAP
        assert (
            descriptor_url(None, "agent-card.json", "h.example.com.")
            == "https://h.example.com/.well-known/agent-card.json"
        )
        assert descriptor_url("urn:x:y", "/card.json", "h.example.com") == (
            "https://h.example.com/card.json"
        )
        assert descriptor_url("urn:x:y", None, "h.example.com") is None
        assert descriptor_url(None, "../etc/passwd", "h.example.com") is None

    @pytest.mark.asyncio
    async def test_check_cap_digest(self):
        with (
            patch("dns_aid.utils.url_safety.validate_fetch_url_async", AsyncMock()),
            patch("dns_aid.utils.url_safety.safe_fetch_bytes", AsyncMock(return_value=BODY)),
        ):
            assert await check_cap_digest(CAP, DIGEST) == ("match", DIGEST)
            assert await check_cap_digest(CAP, "A" * 43) == ("mismatch", DIGEST)

    @pytest.mark.asyncio
    async def test_check_cap_digest_unfetchable_is_unverified(self):
        from dns_aid.utils.url_safety import UnsafeURLError

        with patch(
            "dns_aid.utils.url_safety.validate_fetch_url_async",
            AsyncMock(side_effect=UnsafeURLError("private")),
        ):
            assert await check_cap_digest(CAP, DIGEST) == ("unverified", None)
        with (
            patch("dns_aid.utils.url_safety.validate_fetch_url_async", AsyncMock()),
            patch("dns_aid.utils.url_safety.safe_fetch_bytes", AsyncMock(return_value=None)),
        ):
            assert await check_cap_digest(CAP, DIGEST) == ("unverified", None)

    def test_descriptor_url_refuses_an_empty_host(self):
        """A TargetName of "." must be substituted by the caller, never built as https:///."""
        with pytest.raises(ValueError, match="empty target host"):
            descriptor_url(None, "agent-card.json", ".")
        with pytest.raises(ValueError, match="empty target host"):
            descriptor_url(None, "/card.json", "")
        # An https cap does not use the target, so it is unaffected.
        assert descriptor_url(CAP, "agent-card.json", "") == CAP

    @pytest.mark.asyncio
    @pytest.mark.parametrize("published", [DIGEST + "=", DIGEST + " ", DIGEST + "\n", " " + DIGEST])
    async def test_padded_or_whitespace_digest_is_a_mismatch_in_verify_and_discovery(
        self, published
    ):
        """Both sides compare exactly, so verify never says "match" for a record discovery drops."""
        with (
            patch("dns_aid.utils.url_safety.validate_fetch_url_async", AsyncMock()),
            patch("dns_aid.utils.url_safety.safe_fetch_bytes", AsyncMock(return_value=BODY)),
        ):
            assert await check_cap_digest(CAP, published) == ("mismatch", DIGEST)
            with pytest.raises(CapDigestMismatchError):
                await fetch_cap_document(CAP, expected_sha256=published)

    @pytest.mark.asyncio
    async def test_whitespace_in_published_value_survives_parsing(self):
        """dnspython and the param parser keep a trailing space, so the comparison sees it."""
        result = await _run_verify(
            [f'1 transport.example.com. alpn="a2a" key65400="{CAP}" key65401="{DIGEST} "'],
            BODY,
        )
        assert result.cap_sha256_status == "mismatch"


PUBLIC = "1.1.1.1"
PUBLIC_2 = "8.8.8.8"


def _redirecting_client(location: str, hits: list[str]):
    """httpx.AsyncClient whose transport 302s the first host to ``location``."""
    real = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        hits.append(str(request.url))
        if request.url.host == PUBLIC:
            return httpx.Response(302, headers={"Location": location})
        return httpx.Response(200, content=BODY)

    def factory(**kwargs):
        return real(transport=httpx.MockTransport(handler), **kwargs)

    return factory


class TestRedirects:
    """check_cap_digest follows redirects, and every hop goes through the SSRF guard."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "location",
        [
            "https://10.0.0.1/card.json",
            "https://127.0.0.1/card.json",
            "https://169.254.169.254/latest/meta-data/",
            f"http://{PUBLIC_2}/card.json",
        ],
    )
    async def test_redirect_to_unsafe_target_is_refused(self, location):
        hits: list[str] = []
        with patch("httpx.AsyncClient", _redirecting_client(location, hits)):
            assert await check_cap_digest(f"https://{PUBLIC}/card.json", DIGEST) == (
                "unverified",
                None,
            )
        assert hits == [f"https://{PUBLIC}/card.json"]

    @pytest.mark.asyncio
    async def test_redirect_to_public_https_is_followed(self):
        hits: list[str] = []
        location = f"https://{PUBLIC_2}/card.json"
        with patch("httpx.AsyncClient", _redirecting_client(location, hits)):
            assert await check_cap_digest(f"https://{PUBLIC}/card.json", DIGEST) == (
                "match",
                DIGEST,
            )
        assert hits == [f"https://{PUBLIC}/card.json", location]


class TestScore:
    def _full(self, status):
        return VerifyResult(
            fqdn="a.example.com",
            record_exists=True,
            svcb_valid=True,
            dnssec_valid=True,
            dane_valid=True,
            endpoint_reachable=True,
            cap_sha256_status=status,
        )

    @pytest.mark.parametrize("status", [None, "absent", "match", "unverified"])
    def test_no_penalty(self, status):
        assert self._full(status).security_score == 100

    def test_mismatch_withholds_svcb_points(self):
        result = self._full("mismatch")
        assert result.security_score == 80
        # Discovery refuses the record, so it must not read as "Good".
        assert result.security_rating == "Poor"


def _answers(*texts: str) -> list:
    return [dns.rdata.from_text("IN", "SVCB", t) for t in texts]


def _answer(qname: str, *records: tuple[str, str, str]) -> dns.resolver.Answer:
    """A dnspython SVCB Answer for ``qname`` from (owner, type, rdata) records."""
    response = dns.message.make_response(dns.message.make_query(qname, "SVCB"))
    for owner, rdtype, rdata in records:
        response.answer.append(dns.rrset.from_text(owner, 300, "IN", rdtype, rdata))
    response = dns.message.from_wire(response.to_wire())
    question = response.question[0]
    return dns.resolver.Answer(question.name, question.rdtype, question.rdclass, response)


async def _validate(url: str) -> str:
    # Like the real guard, a URL without a host is refused.
    if not urlparse(url).hostname:
        raise UnsafeURLError(f"URL has no hostname: {url}")
    return url


async def _run_verify(
    svcb: list[str] | dns.resolver.Answer,
    served: bytes | None,
    fqdn: str = "transport.example.com",
    fetch: AsyncMock | None = None,
) -> VerifyResult:
    resolver = MagicMock()
    resolver.resolve = AsyncMock(return_value=_answers(*svcb) if isinstance(svcb, list) else svcb)
    fetch = fetch or AsyncMock(return_value=served)
    with (
        patch("dns_aid.core.validator.make_resolver", return_value=resolver),
        patch.object(
            validator,
            "_check_dnssec_detail",
            AsyncMock(return_value=DNSSECDetail(validated=True)),
        ),
        patch.object(validator, "_check_dane", AsyncMock(return_value=None)),
        patch.object(validator, "_check_endpoint", AsyncMock(return_value={"reachable": True})),
        patch.object(validator, "_check_tls", AsyncMock(return_value=TLSDetail())),
        patch("dns_aid.utils.url_safety.validate_fetch_url_async", _validate),
        patch("dns_aid.utils.url_safety.safe_fetch_bytes", fetch),
    ):
        return await validator.verify(fqdn)


class TestVerify:
    @pytest.mark.asyncio
    async def test_match(self):
        result = await _run_verify(
            [f'1 transport.example.com. alpn="a2a" key65400="{CAP}" key65401="{DIGEST}"'],
            BODY,
        )
        assert result.cap_sha256_status == "match"
        assert result.security_score == 85

    @pytest.mark.asyncio
    async def test_mismatch_reported_and_scored(self):
        result = await _run_verify(
            [f'1 transport.example.com. alpn="a2a" key65400="{CAP}" key65401="{DIGEST}"'],
            BODY + b" ",
        )
        assert result.cap_sha256_status == "mismatch"
        assert DIGEST in result.cap_sha256_note
        assert cap_digest(BODY + b" ") in result.cap_sha256_note
        assert result.security_score == 65
        assert result.security_rating == "Poor"

    @pytest.mark.asyncio
    async def test_absent_is_not_fatal(self):
        result = await _run_verify([f'1 transport.example.com. alpn="a2a" key65400="{CAP}"'], BODY)
        assert result.cap_sha256_status == "absent"
        assert result.security_score == 85

    @pytest.mark.asyncio
    async def test_unreachable_descriptor_is_unverified(self):
        result = await _run_verify(
            [f'1 transport.example.com. alpn="a2a" key65400="{CAP}" key65401="{DIGEST}"'],
            None,
        )
        assert result.cap_sha256_status == "unverified"
        assert result.security_score == 85

    @pytest.mark.asyncio
    async def test_any_mismatching_protocol_record_counts(self):
        mcp_cap = "https://transport.example.com/mcp-card.json"
        result = await _run_verify(
            [
                f'1 transport.example.com. alpn="a2a" key65400="{CAP}" key65401="{DIGEST}"',
                f'2 transport.example.com. alpn="mcp" key65400="{mcp_cap}" key65401="{"B" * 43}"',
            ],
            BODY,
        )
        assert result.cap_sha256_status == "mismatch"
        assert mcp_cap in result.cap_sha256_note

    @pytest.mark.asyncio
    async def test_record_reported_is_lowest_priority(self):
        result = await _run_verify(
            [
                '5 backup.example.com. alpn="a2a" port=8443',
                '1 primary.example.com. alpn="a2a" port=443',
            ],
            BODY,
        )
        assert result.record_exists and result.cap_sha256_status == "absent"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "well_known",
        [
            "agent-card.json",
            # draft-mk-dnsop-svcb-well-known-01 §2.1 length-prefixed list, as discovery reads it
            "\\000\\015agent-card.json",
            "\\000\\015agent-card.json\\000\\011api-catalog",
        ],
    )
    async def test_well_known_decoded_like_discovery(self, well_known):
        url = "https://transport.example.com/.well-known/agent-card.json"
        fetch = AsyncMock(side_effect=lambda u, **_: BODY if u == url else None)
        result = await _run_verify(
            [f'1 transport.example.com. alpn="a2a" key65401="{DIGEST}" key65409="{well_known}"'],
            BODY,
            fetch=fetch,
        )
        assert result.cap_sha256_status == "match"
        assert fetch.await_args.args[0] == url


WELL_KNOWN = "https://transport.example.com/.well-known/agent-card.json"


def _served_only_at(url: str) -> AsyncMock:
    """safe_fetch_bytes that serves BODY at ``url`` and 404s everywhere else."""
    return AsyncMock(side_effect=lambda u, **_: BODY if u == url else None)


class TestRootTarget:
    """RFC 9460 §2.5.2: a ServiceMode TargetName of "." is the owner name."""

    @pytest.mark.asyncio
    async def test_root_target_correct_pin_matches(self):
        answer = _answer(
            "transport.example.com.",
            (
                "transport.example.com.",
                "SVCB",
                f'1 . alpn="a2a" key65401="{DIGEST}" key65409="agent-card.json"',
            ),
        )
        fetch = _served_only_at(WELL_KNOWN)
        result = await _run_verify(answer, BODY, fetch=fetch)
        assert result.cap_sha256_status == "match"
        assert WELL_KNOWN in result.cap_sha256_note
        assert fetch.await_args.args[0] == WELL_KNOWN

    @pytest.mark.asyncio
    async def test_root_target_wrong_pin_is_a_mismatch(self):
        """Regression: the well-known URL had no host, so a wrong pin kept the full score."""
        answer = _answer(
            "transport.example.com.",
            (
                "transport.example.com.",
                "SVCB",
                f'1 . alpn="a2a" key65401="{"A" * 43}" key65409="agent-card.json"',
            ),
        )
        result = await _run_verify(answer, BODY, fetch=_served_only_at(WELL_KNOWN))
        assert result.cap_sha256_status == "mismatch"
        assert result.security_rating == "Poor"
        # Same record with a matching pin scores 85; the mismatch costs the SVCB points.
        assert result.security_score < 85

    @pytest.mark.asyncio
    async def test_root_target_behind_cname_uses_the_canonical_name(self):
        """The owner is where the SVCB RRset was found, not the name queried."""
        answer = _answer(
            "billing.example.com.",
            ("billing.example.com.", "CNAME", "agent7.provider.example."),
            (
                "agent7.provider.example.",
                "SVCB",
                f'1 . alpn="mcp" key65401="{DIGEST}" key65409="agent-card.json"',
            ),
        )
        url = "https://agent7.provider.example/.well-known/agent-card.json"
        fetch = _served_only_at(url)
        result = await _run_verify(answer, BODY, fqdn="billing.example.com", fetch=fetch)
        assert result.cap_sha256_status == "match"
        assert fetch.await_args.args[0] == url

    def test_alias_mode_root_target_is_not_substituted(self):
        """RFC 9460 §2.5.1: AliasMode "." means "no service"; it never becomes a host."""
        answer = _answer(
            "transport.example.com.",
            ("transport.example.com.", "SVCB", "0 ."),
            ("transport.example.com.", "SVCB", f'1 h.example.com. alpn="a2a" key65401="{DIGEST}"'),
        )
        pins = validator._cap_pins(
            sorted(answer, key=lambda r: r.priority), "transport.example.com"
        )
        assert [p["target"] for p in pins] == ["h.example.com"]

    @pytest.mark.asyncio
    async def test_alias_mode_root_target_fetches_nothing(self):
        answer = _answer("transport.example.com.", ("transport.example.com.", "SVCB", "0 ."))
        fetch = AsyncMock(return_value=BODY)
        result = await _run_verify(answer, BODY, fetch=fetch)
        assert result.cap_sha256_status == "absent"
        fetch.assert_not_awaited()
