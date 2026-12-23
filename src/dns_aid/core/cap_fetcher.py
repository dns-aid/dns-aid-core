# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""
Fetch agent capability document from cap URI (IETF draft-compliant).

Per IETF draft-mozleywilliams-dnsop-dnsaid-02, the SVCB record may contain
a `cap` parameter with a URI pointing to a JSON capability document. This module
fetches and parses that document.

The capability document schema:
{
    "capabilities": ["travel", "booking", "calendar"],
    "version": "1.0.0",
    "description": "Booking agent for travel reservations",
    "use_cases": ["flight-booking", "hotel-reservation"],
    "protocols": ["mcp"],
    "authentication": "oauth2",
    "rate_limit": "100/min",
    "contact": "ops@example.com"
}
"""

from __future__ import annotations

import functools
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, ParamSpec, TypeVar

import httpx
import structlog

_P = ParamSpec("_P")
_R = TypeVar("_R")

logger = structlog.get_logger(__name__)

# Maximum response size for capability document fetches (256KB).
# Cap documents are structured metadata — 256KB is very generous.
_MAX_CAP_RESPONSE_BYTES = 256_000


class CapDigestMismatchError(Exception):
    """Raised when a fetched cap document's SHA-256 disagrees with the pin.

    Per draft-mozleywilliams-dnsop-dnsaid-02 §6.1, a digest mismatch MUST
    cause the consumer to refuse to use the record — distinct from a
    network/parse failure where falling back to a lower-priority source
    is acceptable. The discoverer catches this explicitly and drops the
    affected record, rather than silently downgrading to TXT.
    """

    def __init__(self, cap_uri: str, expected: str, actual: str) -> None:
        super().__init__(f"cap digest mismatch for {cap_uri}: expected={expected} actual={actual}")
        self.cap_uri = cap_uri
        self.expected = expected
        self.actual = actual


@dataclass
class CapabilityDocument:
    """Parsed capability document from a cap URI."""

    capabilities: list[str] = field(default_factory=list)
    version: str | None = None
    description: str | None = None
    use_cases: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    raw_data: dict[str, Any] = field(default_factory=dict)


def _verify_cap_digest(content: bytes, expected_sha256: str, cap_uri: str) -> None:
    """Verify SHA-256 digest of capability document content.

    Raises CapDigestMismatchError on mismatch so callers can distinguish
    a digest failure (MUST refuse, per draft §6.1) from a network/parse
    failure (fall back to a lower-priority capability source).
    """
    actual_digest = cap_digest(content)
    if actual_digest != expected_sha256:
        logger.warning(
            "Cap document SHA-256 mismatch",
            cap_uri=cap_uri,
            expected=expected_sha256,
            actual=actual_digest,
        )
        raise CapDigestMismatchError(cap_uri, expected_sha256, actual_digest)


def cap_digest(content: bytes) -> str:
    """The ``cap-sha256`` form of a digest: unpadded base64url SHA-256."""
    import base64
    import hashlib

    return base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode("ascii")


def descriptor_url(cap_uri: str | None, well_known_path: str | None, target: str) -> str | None:
    """The descriptor URL a ``cap-sha256`` pin applies to, or ``None``.

    Same precedence as discovery: an ``https://`` ``cap`` first, else the
    ``well-known`` value on the SVCB target (bare RFC 8615 suffix or an
    absolute origin path). Non-https ``cap`` locators are not fetchable.

    ``target`` must be a host name. A ServiceMode TargetName of ``.`` stands
    for the owner name (RFC 9460 §2.5.2) and the caller substitutes it. An
    empty host raises ``ValueError`` instead of building ``https:///...``,
    which would leave the pin silently unchecked.
    """
    if cap_uri and cap_uri.lower().startswith("https://"):
        return cap_uri
    if not well_known_path:
        return None
    from dns_aid.utils.validation import ValidationError, validate_well_known_path

    try:
        path = validate_well_known_path(well_known_path)
    except ValidationError:
        return None
    host = target.rstrip(".")
    if not host:
        raise ValueError("descriptor_url: empty target host (substitute the owner name for '.')")
    if path.startswith("/"):
        return f"https://{host}{path}"
    return f"https://{host}/.well-known/{path}"


async def check_cap_digest(
    url: str, expected_sha256: str, timeout: float = 10.0
) -> tuple[str, str | None]:
    """Fetch ``url`` and compare its SHA-256 with ``expected_sha256``.

    Returns ``(status, actual_digest)`` with status ``"match"``,
    ``"mismatch"`` or ``"unverified"`` (blocked by the SSRF guard, not
    fetched, too large, or any transport error; ``actual_digest`` is
    ``None`` then). Never raises for network errors: a pin that cannot be
    checked is reported, not fatal.
    """
    from dns_aid.utils.url_safety import (
        ResponseTooLargeError,
        UnsafeURLError,
        safe_fetch_bytes,
        validate_fetch_url_async,
    )

    try:
        await validate_fetch_url_async(url)
        body = await safe_fetch_bytes(
            url,
            max_bytes=_MAX_CAP_RESPONSE_BYTES,
            timeout=timeout,
            follow_redirects=True,
            max_redirects=3,
        )
    except (UnsafeURLError, ResponseTooLargeError, httpx.HTTPError, OSError) as e:
        logger.debug("cap-sha256 check: descriptor not fetched", url=url, error=str(e))
        return "unverified", None
    if body is None:
        return "unverified", None
    actual = cap_digest(body)
    # Exact comparison, as _verify_cap_digest does for discovery: a padded or
    # whitespace-trailing published value is a mismatch in both, so verify
    # never reports "match" for a record discovery refuses.
    return ("match" if actual == expected_sha256 else "mismatch"), actual


def _extract_string_list(data: dict[str, Any], key: str) -> list[str]:
    """Extract and validate a list-of-strings field from capability data."""
    value = data.get(key, [])
    if isinstance(value, list):
        return [str(item) for item in value if item]
    return []


def _extract_capabilities_multi_format(data: dict[str, Any]) -> list[str]:
    """Extract capabilities from multiple JSON formats.

    Handles three formats encountered in the wild:
    1. DNS-AID native: {"capabilities": ["travel", "booking"]}
    2. Non-standard object list: {"capabilities": [{"name": "travel"}]}
    3. A2A agent card: {"skills": [{"id": "travel", "name": "Travel Booking"}]}

    Priority: capabilities (string list) > capabilities (object list) > skills
    """
    # Try "capabilities" field first
    caps = data.get("capabilities")
    if isinstance(caps, list) and caps:
        first = caps[0]
        if isinstance(first, str):
            # Format 1: string list — DNS-AID native
            return [str(c) for c in caps if c]
        elif isinstance(first, dict):
            # Format 2: object list — extract "name" or "id"
            result = []
            for item in caps:
                if isinstance(item, dict):
                    name = item.get("name") or item.get("id") or ""
                    if name:
                        result.append(str(name))
            return result

    # Try A2A "skills" field
    skills = data.get("skills")
    if isinstance(skills, list) and skills:
        result = []
        for skill in skills:
            if isinstance(skill, dict):
                skill_id = skill.get("id") or skill.get("name") or ""
                if skill_id:
                    result.append(str(skill_id))
        return result

    return []


_DESCRIPTOR_FETCH: ContextVar[bool] = ContextVar("dns_aid_descriptor_fetch", default=True)


def descriptor_fetch_enabled() -> bool:
    """Whether capability descriptors may be fetched in the current context."""
    return _DESCRIPTOR_FETCH.get()


@contextmanager
def descriptor_fetching(enabled: bool) -> Iterator[None]:
    """Allow or forbid descriptor fetches for lookups made inside the block.

    With ``enabled=False`` every :func:`fetch_cap_document` call in the block
    returns ``None`` without opening a connection, and discovery records
    ``capability_source="descriptor_not_fetched"``.
    """
    token = _DESCRIPTOR_FETCH.set(enabled)
    try:
        yield
    finally:
        _DESCRIPTOR_FETCH.reset(token)


def scoped_descriptor_fetching(
    fn: Callable[_P, Awaitable[_R]],
) -> Callable[_P, Awaitable[_R]]:
    """Decorate an async entry point that takes a ``fetch_descriptors=`` keyword."""

    @functools.wraps(fn)
    async def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        with descriptor_fetching(bool(kwargs.get("fetch_descriptors", True))):
            return await fn(*args, **kwargs)

    return wrapper


async def fetch_cap_document(
    cap_uri: str,
    timeout: float = 10.0,
    expected_sha256: str | None = None,
    *,
    follow_redirects: bool = True,
) -> CapabilityDocument | None:
    """
    Fetch and parse the capability document at the given URI.

    Returns None on failure (caller should fall back to TXT).

    Args:
        cap_uri: HTTPS URI to the capability document JSON.
        timeout: HTTP request timeout in seconds.
        expected_sha256: Base64url-encoded SHA-256 digest to verify against
            the fetched content. If provided and the digest doesn't match,
            raises CapDigestMismatchError (per draft-02 §6.1 the record MUST
            be refused — distinct from network/parse failures, which return
            None). If None, skips integrity verification.

    Returns:
        CapabilityDocument if successfully fetched and parsed, None otherwise.
    """
    if not _DESCRIPTOR_FETCH.get():
        logger.debug("Descriptor fetching disabled; not fetched", cap_uri=cap_uri)
        return None

    logger.debug("Fetching capability document", cap_uri=cap_uri)

    # SSRF protection: validate URL before fetching
    try:
        from dns_aid.utils.url_safety import UnsafeURLError, validate_fetch_url_async

        await validate_fetch_url_async(cap_uri)
    except UnsafeURLError as e:
        logger.warning("Cap URI blocked by SSRF protection", cap_uri=cap_uri, error=str(e))
        return None

    try:
        from dns_aid.utils.url_safety import ResponseTooLargeError, safe_fetch_bytes

        body = await safe_fetch_bytes(
            cap_uri,
            max_bytes=_MAX_CAP_RESPONSE_BYTES,
            timeout=timeout,
            follow_redirects=follow_redirects,
            max_redirects=3 if follow_redirects else 0,
        )
        if body is None:
            logger.debug("Cap document fetch failed (non-200)", cap_uri=cap_uri)
            return None

        # Integrity check — raises CapDigestMismatchError on mismatch.
        # We let it propagate so the discoverer can refuse the record
        # rather than silently downgrading to TXT fallback (§6.1).
        if expected_sha256:
            _verify_cap_digest(body, expected_sha256, cap_uri)

        import json

        data = json.loads(body)

        if not isinstance(data, dict):
            logger.debug("Cap document is not a JSON object", cap_uri=cap_uri)
            return None

        capabilities = _extract_capabilities_multi_format(data)
        use_cases = _extract_string_list(data, "use_cases")

        known_keys = {"capabilities", "version", "description", "use_cases"}
        metadata = {k: v for k, v in data.items() if k not in known_keys}

        doc = CapabilityDocument(
            capabilities=capabilities,
            version=data.get("version"),
            description=data.get("description"),
            use_cases=use_cases,
            metadata=metadata,
            raw_data=data,
        )

        logger.debug(
            "Cap document fetched successfully",
            cap_uri=cap_uri,
            capabilities_count=len(doc.capabilities),
        )
        return doc

    except CapDigestMismatchError:
        # Re-raise so the caller can distinguish digest mismatch (MUST
        # refuse the record per §6.1) from network failures (fall back).
        raise
    except ResponseTooLargeError:
        logger.warning(
            "Cap document response too large — skipping",
            cap_uri=cap_uri,
            limit=_MAX_CAP_RESPONSE_BYTES,
        )
        return None
    except httpx.TimeoutException:
        logger.debug("Cap document fetch timed out", cap_uri=cap_uri)
        return None
    except httpx.ConnectError:
        logger.debug("Cap document connection failed", cap_uri=cap_uri)
        return None
    except Exception as e:
        logger.debug(
            "Cap document fetch error",
            cap_uri=cap_uri,
            error=str(e),
        )
        return None
