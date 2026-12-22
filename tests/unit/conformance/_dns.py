# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""A loopback DNS server that answers from a conformance vector.

It speaks the real wire protocol, so the client under test uses its own
resolver, parser and error handling. Wildcards follow RFC 4592. Queries are
logged so a test can assert what the client did *not* ask.

It plays the *resolver*, not a signed zone: "bogus" is a SERVFAIL with an
Extended DNS Error and "authenticated" is the AD bit. No signature is ever
created or checked here.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdatatype
import dns.rrset

MAX_UDP = 512


class HarnessError(Exception):
    """The test bench itself is wrong. Never a statement about the client."""


def _name(text: str) -> dns.name.Name:
    return dns.name.from_text(text.lower())


def _escape(value: bytes) -> str:
    """SvcParam value in quoted presentation form, every octet as ``\\DDD``."""
    return '"' + "".join(f"\\{octet:03d}" for octet in value) + '"'


def _svcb_text(record: Mapping[str, Any], keys: Mapping[str, str]) -> str:
    parts = [str(record.get("priority", 1)), record["target"].rstrip(".") + "."]
    for key, value in record.get("params", {}).items():
        wire_key = keys.get(key, key)
        if isinstance(value, dict):
            raw = bytes.fromhex(value["hex"])
            parts.append(f"{wire_key}={_escape(raw)}" if raw else wire_key)
        elif isinstance(value, list):
            parts.append(f'{wire_key}="{",".join(value)}"')
        elif isinstance(value, int):
            parts.append(f"{wire_key}={value}")
        else:
            parts.append(f"{wire_key}={_escape(value.encode())}")
    return " ".join(parts)


@dataclass
class Zone:
    """Vector records plus forced outcomes, with RFC 1034 / 4592 lookup."""

    rrsets: dict[tuple[dns.name.Name, str], list[dns.rdata.Rdata]] = field(default_factory=dict)
    outcomes: dict[tuple[dns.name.Name, str], Mapping[str, Any]] = field(default_factory=dict)
    ad_bit: bool = False

    @classmethod
    def build(
        cls,
        records: Sequence[Mapping[str, Any]],
        outcomes: Sequence[Mapping[str, Any]],
        *,
        keys: Mapping[str, str],
        ad_bit: bool = False,
    ) -> Zone:
        """Encode vector records; ``keys`` maps symbolic SvcParamKeys to wire keys."""
        zone = cls(ad_bit=ad_bit)
        for record in records:
            rdtype = record["type"]
            if rdtype in ("SVCB", "HTTPS"):
                text = _svcb_text(record, keys)
            elif rdtype == "TXT":
                text = " ".join(_escape(s.encode()) for s in record["strings"])
            else:
                text = record["address"]
            rdata = dns.rdata.from_text("IN", rdtype, text)
            zone.rrsets.setdefault((_name(record["name"]), rdtype), []).append(rdata)
        for outcome in outcomes:
            zone.outcomes[(_name(outcome["name"]), outcome["type"])] = outcome
        return zone

    def _names(self) -> set[dns.name.Name]:
        """Every existing name, empty non-terminals included."""
        names = {dns.name.root}
        for owner, _ in self.rrsets:
            current = owner
            while current != dns.name.root:
                names.add(current)
                current = current.parent()
        return names

    def lookup(
        self, name: dns.name.Name, rdtype: str
    ) -> tuple[dns.rcode.Rcode, list[dns.rdata.Rdata]]:
        """``(rcode, rdatas)``. NODATA is NOERROR with an empty list."""
        names = self._names()
        if name not in names:
            encloser = name.parent()
            while encloser not in names:
                encloser = encloser.parent()
            wildcard = dns.name.Name((b"*",) + encloser.labels)
            if wildcard not in names:
                return dns.rcode.NXDOMAIN, []
            name = wildcard
        return dns.rcode.NOERROR, self.rrsets.get((name, rdtype), [])


@dataclass
class DnsServer(asyncio.DatagramProtocol):
    """Serves one :class:`Zone` over UDP (and to the DoH endpoint)."""

    zone: Zone
    queries: list[tuple[str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    port: int = 0
    _transport: asyncio.DatagramTransport | None = None

    async def start(self) -> None:
        """Bind an ephemeral loopback port."""
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: self, local_addr=("127.0.0.1", 0)
        )
        self.port = transport.get_extra_info("sockname")[1]

    def stop(self) -> None:
        """Close the socket."""
        if self._transport is not None:
            self._transport.close()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        """Keep the transport for replies."""
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Any) -> None:
        """Answer one UDP query, or stay silent for a forced timeout."""
        try:
            reply = self.answer(data)
            if reply is not None and len(reply) > MAX_UDP:
                raise HarnessError(f"reply is {len(reply)} octets, over the {MAX_UDP} UDP limit")
        except Exception as exc:  # an exception here would look like a timeout
            self.errors.append(repr(exc))
            return
        if reply is not None and self._transport is not None:
            self._transport.sendto(reply, addr)

    def answer(self, wire: bytes) -> bytes | None:
        """The reply to one query in wire form, or ``None`` to drop it."""
        query = dns.message.from_wire(wire)
        question = query.question[0]
        rdtype = dns.rdatatype.to_text(question.rdtype)
        name = _name(question.name.to_text())
        self.queries.append((name.to_text(omit_final_dot=True), rdtype))

        response = dns.message.make_response(query, recursion_available=True)
        outcome = self.zone.outcomes.get((name, rdtype))
        if outcome is not None:
            if outcome["result"] == "TIMEOUT":
                return None
            response.set_rcode(dns.rcode.from_text(outcome["result"]))
            if "ede" in outcome:
                option = dns.edns.EDEOption(outcome["ede"])
                response.use_edns(edns=0, options=[option])
            return response.to_wire()

        rcode, rdatas = self.zone.lookup(name, rdtype)
        response.set_rcode(rcode)
        if self.zone.ad_bit:
            response.flags |= dns.flags.AD
        if rdatas:
            response.answer.append(dns.rrset.from_rdata_list(question.name, 60, rdatas))
        # dnspython shuffles RRsets on output by default; vectors fix the order.
        return response.to_wire(want_shuffle=False)
