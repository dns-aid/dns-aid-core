# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Which existing RRs a DNS-AID write is allowed to replace.

A flat agent owner (``{name}.{domain}``) is shared:

- draft-02 §3.1.1 puts one SVCB record per agent protocol in the RRset at
  the same owner, so publishing ``mcp`` must not remove the ``a2a`` record.
- Other DNS-based discovery publishers (for example the common-params
  TXT ``txtvers=1 proto=a2a ...`` and its SVCB ``alpn="h2"
  key65420="a2a"``) may use the same owner.

Backends that used to replace the whole SVCB / TXT RRset on every write use
these predicates to delete only the RRs DNS-AID owns for the record being
written, and keep everything else. The functions are pure and work on the
presentation forms every backend already has (a params dict for the record
being written, the rdata text or the list of character-strings for the
existing RRs) so each backend can apply them to its own API shape.

Known limitations:

- Applied by the ddns, route53, cloudflare and mock backends only. The
  cloud_dns, ns1, akamai_edgedns and infoblox backends still replace the
  whole SVCB and TXT RRsets (issue #246 tracks them).
- Every backend reads the RRset and then writes it, with no precondition
  between the two. Two publishes for different protocols at the same owner
  that run at the same time can still lose one of the records (Route 53
  UPSERT has no precondition; the DDNS update carries no prerequisite).
- Unpublish (``delete_record``) still removes the whole RRset, including
  RRs other publishers placed at the owner.
"""

from __future__ import annotations

import shlex
from collections.abc import Iterable, Mapping, Sequence

from dns_aid.core.bap import split_bap_token
from dns_aid.core.models import DNS_AID_KEY_MAP

# TXT keys written by AgentRecord.to_txt_values(), plus the ``dnsaid_``
# prefix used when private-use SvcParamKeys are demoted to TXT. A TXT RR at
# an agent owner whose first character-string uses one of these keys is
# DNS-AID metadata and is replaced on publish; any other TXT RR is foreign.
DNS_AID_TXT_KEYS: frozenset[str] = frozenset(
    {"capabilities", "version", "description", "use_cases", "category"}
)
DNS_AID_TXT_PREFIX = "dnsaid_"

_BAP_KEYS = ("bap", DNS_AID_KEY_MAP["bap"])


def txt_key(value: str) -> str:
    """Return the key of a ``key=value`` TXT string (lowercased).

    A string without ``=`` is its own key, so a bare value only ever
    matches an identical bare value.
    """
    key, sep, _ = value.partition("=")
    return (key if sep else value).strip().lower()


def txt_rr_is_replaced(existing_strings: Sequence[str], new_values: Iterable[str]) -> bool:
    """Whether a DNS-AID TXT write should replace an existing TXT RR.

    The RR is replaced when its first character-string uses a key DNS-AID
    writes at agent owners (``capabilities=``, ``version=``, ...,
    ``dnsaid_key65400=``), or a key that the current write itself sets
    (which covers the ``agents=`` index TXT and other single-purpose
    owners). Everything else, such as ``"txtvers=1" "proto=a2a"``, is kept.

    The match is on the key alone, so a foreign TXT RR whose first
    character-string happens to use one of these keys (for example another
    publisher's ``version=...``) is treated as DNS-AID's and replaced.
    """
    if not existing_strings:
        return False
    key = txt_key(existing_strings[0])
    if key == "v":
        # The TXT-fallback body starts with ``v=1``, but so do SPF (``v=spf1``),
        # DKIM (``v=DKIM1``), DMARC, BIMI and MTA-STS. Matching on the key
        # alone deleted a zone's SPF on the first fallback publish. An RR
        # under ``v`` is DNS-AID's only when it parses as a v=1 fallback record.
        return _is_txt_fallback_rr(existing_strings)
    if key in DNS_AID_TXT_KEYS or key.startswith(DNS_AID_TXT_PREFIX):
        return True
    return key in {txt_key(v) for v in new_values}


def _is_txt_fallback_rr(strings: Sequence[str]) -> bool:
    from dns_aid.core._txt_fallback import parse_txt_fallback

    return parse_txt_fallback([s.encode("utf-8") for s in strings]) is not None


# RFC 1035 §3.3: a <character-string> is at most 255 octets.
_MAX_CHARACTER_STRING = 255


def txt_character_strings(value: str) -> list[str]:
    """Split one logical TXT value into <character-string>s of <= 255 octets.

    Splits on UTF-8 octet length without cutting a multi-byte character.
    Readers that concatenate the strings with no separator (the TXT-fallback
    parser, SPF) get the value back unchanged. A value that fits is returned
    as a single string, so short values encode exactly as before.
    """
    if len(value.encode("utf-8")) <= _MAX_CHARACTER_STRING:
        return [value]
    chunks: list[str] = []
    current = ""
    size = 0
    for char in value:
        n = len(char.encode("utf-8"))
        if size + n > _MAX_CHARACTER_STRING:
            chunks.append(current)
            current, size = "", 0
        current += char
        size += n
    if current:
        chunks.append(current)
    return chunks


def txt_presentation(value: str) -> str:
    """One logical TXT value as RR presentation text: ``"a" "b"``.

    Each <character-string> is quoted with ``\\`` and ``"`` escaped (RFC 1035
    §5.1), so a value with quotes or spaces stays one string and a value over
    255 octets becomes several strings of one RR instead of being refused.
    """
    return " ".join(
        '"' + chunk.replace("\\", "\\\\").replace('"', '\\"') + '"'
        for chunk in txt_character_strings(value)
    )


def txt_strings(presentation: str) -> list[str]:
    """Character-strings of a TXT RR in presentation form (``"a" "b"``).

    Falls back to the whole text as one string when it does not parse.
    """
    import dns.exception
    import dns.rdata
    import dns.rdataclass
    import dns.rdatatype

    try:
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, presentation)
    except (dns.exception.DNSException, ValueError):
        return [presentation]
    return [s.decode("utf-8", errors="replace") for s in rdata.strings]  # type: ignore[attr-defined]


def _first_alpn(alpn: str | None) -> str | None:
    if not alpn:
        return None
    for token in alpn.strip().strip('"').split(","):
        token = token.strip().lower()
        if token:
            return token
    return None


def svcb_identity(params: Mapping[str, str]) -> str | None:
    """The agent protocol a ServiceMode SVCB record is published for.

    Same order as the discoverer's ``_reconcile_protocol``: the ``bap``
    token (``key65402``) when present, else the first ``alpn`` id. ``None``
    when the record carries neither.
    """
    for key in _BAP_KEYS:
        raw = params.get(key)
        if raw:
            token = split_bap_token(str(raw).strip().strip('"').split(",")[0])[0]
            if token:
                return token.strip().lower()
    return _first_alpn(params.get("alpn"))


def parse_svcb_text(rdata_text: str) -> tuple[int, dict[str, str]] | None:
    """Parse SVCB presentation text (``1 target. alpn="a2a" port=443``).

    Returns ``(priority, params)`` with lowercased keys and unquoted values,
    or ``None`` when the text cannot be parsed.
    """
    try:
        parts = shlex.split(rdata_text)
    except ValueError:
        return None
    if not parts:
        return None
    try:
        priority = int(parts[0])
    except ValueError:
        return None
    params: dict[str, str] = {}
    for part in parts[2:]:
        key, sep, value = part.partition("=")
        params[key.strip().lower()] = value if sep else ""
    return priority, params


def svcb_rr_is_replaced(
    existing_priority: int,
    existing_params: Mapping[str, str],
    new_priority: int,
    new_params: Mapping[str, str],
) -> bool:
    """Whether a DNS-AID SVCB write should replace an existing SVCB RR.

    - Writing AliasMode (priority 0): AliasMode must be alone in its RRset
      (RFC 9460 §2.4.2), so every existing RR is replaced.
    - Writing ServiceMode for a protocol: replace an existing AliasMode RR
      (it would mask the new record) and the existing ServiceMode RR for
      the same protocol (same ``bap`` token, else same first ``alpn``).
      RRs for other protocols, including foreign records such as
      ``alpn="h2" key65420="a2a"``, are kept.
    - Writing ServiceMode with no protocol identity: replace everything,
      the previous behaviour.
    """
    if new_priority == 0 or existing_priority == 0:
        return True
    new_id = svcb_identity(new_params)
    if new_id is None:
        return True
    return svcb_identity(existing_params) == new_id


def svcb_text_is_replaced(
    rdata_text: str, new_priority: int, new_params: Mapping[str, str]
) -> bool:
    """:func:`svcb_rr_is_replaced` for an existing RR in presentation text.

    Text that cannot be parsed is kept: never delete what we cannot read.
    """
    parsed = parse_svcb_text(rdata_text)
    if parsed is None:
        return False
    priority, params = parsed
    return svcb_rr_is_replaced(priority, params, new_priority, new_params)
