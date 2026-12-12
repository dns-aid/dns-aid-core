# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""TXT-fallback publishing through a real writer, and TXT ownership (#193 review).

The publisher tests use MockBackend, which stores values as given, so they
never caught that the real writers quoted each value as one string: a signed
body is over 255 octets and was refused, and quotes inside it split the string.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import dns.message
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.update
import pytest

from dns_aid.backends._ownership import (
    txt_character_strings,
    txt_presentation,
    txt_rr_is_replaced,
)
from dns_aid.backends.ddns import DDNSBackend
from dns_aid.core._txt_fallback import build_txt_fallback, parse_txt_fallback
from dns_aid.core.models import AgentRecord, Protocol

SIG = "eyJhbGciOiJFUzI1NiJ9." + "A" * 300 + "." + "B" * 86


def _agent() -> AgentRecord:
    return AgentRecord(
        name="chat",
        domain="example.com",
        protocol=Protocol.MCP,
        target_host="mcp.example.com",
        port=443,
        capabilities=["chat"],
        connect_meta="a b",
        realm="it's",
        well_known_path="agent-card.json",
        sig=SIG,
    )


# --- ownership: SPF, DKIM and friends are never DNS-AID's ------------------


@pytest.mark.parametrize(
    "foreign",
    [
        ["v=spf1 -all"],
        ["v=spf1 include:_spf.example.net ~all"],
        ["v=DKIM1; k=rsa; p=MIIBIjANBgkq"],
        ["v=DMARC1; p=reject"],
        ["v=STSv1; id=20261210"],
        ["v=BIMI1; l=https://example.com/logo.svg"],
    ],
)
def test_foreign_v_records_are_kept(foreign: list[str]) -> None:
    body = build_txt_fallback(_agent())
    assert txt_rr_is_replaced(foreign, [body]) is False


def test_an_existing_fallback_record_is_replaced() -> None:
    assert txt_rr_is_replaced(["v=1 target=old.example.com alpn=mcp"], ["version=1.0.0"]) is True


# --- presentation: escape and split at 255 octets --------------------------


def test_short_plain_value_encodes_as_before() -> None:
    assert txt_presentation("version=1.0.0") == '"version=1.0.0"'


def test_quotes_and_backslashes_are_escaped() -> None:
    rr = dns.rdata.from_text("IN", "TXT", txt_presentation('a "b" \\ c'))
    assert rr.strings == (b'a "b" \\ c',)


def test_long_value_splits_without_cutting_a_character() -> None:
    value = "é" * 200  # 400 octets
    chunks = txt_character_strings(value)
    assert all(len(c.encode()) <= 255 for c in chunks)
    assert "".join(chunks) == value
    rr = dns.rdata.from_text("IN", "TXT", txt_presentation(value))
    assert b"".join(rr.strings).decode() == value


# --- DDNS end to end --------------------------------------------------------


@pytest.mark.asyncio
async def test_ddns_publishes_a_signed_fallback_body_that_rediscovers() -> None:
    """Through DDNSBackend.create_txt_record with dns.query.tcp mocked."""
    backend = DDNSBackend(
        server="127.0.0.1", key_name="k", key_secret="dGVzdHNlY3JldA==", key_algorithm="hmac-sha256"
    )
    agent = _agent()
    body = build_txt_fallback(agent)
    assert len(body.encode()) > 255
    owner = "chat.example.com."
    existing = dns.rrset.from_text_list(
        owner,
        300,
        "IN",
        "TXT",
        ['"v=spf1 -all"', '"v=1 target=old.example.com alpn=mcp"', '"capabilities=old"'],
    )
    updates: list[dns.update.Update] = []

    def tcp(message, *args, **kwargs):
        response = MagicMock()
        response.rcode.return_value = dns.rcode.NOERROR
        if isinstance(message, dns.update.UpdateMessage):
            updates.append(message)
            return response
        reply = dns.message.make_response(message)
        reply.answer.append(existing)
        return reply

    with patch("dns.query.tcp", side_effect=tcp):
        await backend.create_txt_record(
            zone="example.com", name="chat", values=[body, *agent.to_txt_values()], ttl=300
        )

    assert len(updates) == 1
    deleted, added = [], []
    for rrset in updates[0].update:
        # dnspython marks a deletion with ``deleting`` (class NONE), not rdclass
        target = deleted if rrset.deleting == dns.rdataclass.NONE else added
        target.extend(b"".join(r.strings).decode() for r in rrset)

    assert "v=spf1 -all" not in deleted  # SPF kept
    assert "v=1 target=old.example.com alpn=mcp" in deleted  # our old record replaced
    fallback = [v for v in added if v.startswith("v=1 ")]
    assert len(fallback) == 1
    parsed = parse_txt_fallback([fallback[0].encode()])
    assert parsed is not None
    assert parsed.sig == SIG
    assert parsed.connect_meta == "a b"
    assert parsed.realm == "it's"
    assert parsed.well_known == "agent-card.json"
