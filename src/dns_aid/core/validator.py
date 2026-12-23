# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""
DNS-AID Validator: Verify agent DNS records and security.

Handles DNSSEC validation, DANE/TLSA verification, and endpoint health checks.

DNSSEC requirement posture (draft-mozleywilliams-dnsop-dnsaid-02 §6.2):

The draft uses the **SHOULD** posture, not MAY/MUST. Verbatim:

    "Consumers SHOULD authenticate the TLS endpoint of a DNS-AID agent
    using DANE TLSA records (RFC 6698) wherever both DNSSEC and TLSA
    are available."

DNS-AID records served without DNSSEC continue to verify under this
module — DNSSEC absence is not in itself a failure. When TLSA records
ARE present, DNSSEC absence makes the TLSA records untrustworthy
(RFC 6698 §10.1 — TLSA without DNSSEC offers no integrity guarantee).

When TLSA records are present without a validated DNSSEC chain the
validator treats DANE as untrustworthy: ``dane_valid`` is demoted to
``None`` and the +15 ``security_score`` credit is gated on
``dnssec_valid``, so an unsigned TLSA record cannot inflate the trust
score.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import ssl
import time
from collections.abc import Sequence
from datetime import UTC

import dns.asyncresolver
import dns.flags
import dns.name
import dns.rdatatype
import dns.resolver
import httpx
import structlog

from dns_aid.core.models import CapSha256Status, DNSSECDetail, TLSDetail, VerifyResult
from dns_aid.core.resolver import current_nameservers, make_resolver, scoped_nameservers

logger = structlog.get_logger(__name__)


@scoped_nameservers
async def verify(
    fqdn: str,
    *,
    verify_dane_cert: bool = False,
    nameservers: str | Sequence[str] | None = None,
    probe_endpoint: bool = True,
    fetch_descriptors: bool = True,
) -> VerifyResult:
    """
    Verify DNS-AID records for an agent.

    Checks:
    - DNS record exists
    - SVCB record is valid
    - DNSSEC chain is validated
    - DANE/TLSA certificate binding (if configured)
    - Endpoint is reachable

    Args:
        fqdn: Fully qualified domain name of agent record
              (e.g., "chat.example.com")
        verify_dane_cert: If True, perform full DANE certificate matching
                         (connect to endpoint and compare TLS cert against
                         TLSA record). Default False (existence check only).
        nameservers: Recursive resolver(s) to query instead of the system
                     resolver: an IP address, ``IP#port``, an ``https://``
                     DoH URL, or a list. ``dnssec_valid`` is that resolver's
                     AD bit. See :mod:`dns_aid.core.resolver`.
        probe_endpoint: If False, no connection is made to the agent's
                        endpoint: reachability and TLS detail are not
                        checked, ``endpoint_probed`` is False, and the
                        endpoint's 15 points are not awarded. Cannot be
                        combined with ``verify_dane_cert``. Default True.
        fetch_descriptors: If False, the descriptor is not fetched to check
                           ``cap-sha256``: a published pin is reported as
                           ``unverified``. Default True.

    Returns:
        VerifyResult with security validation results

    Raises:
        ValueError: ``verify_dane_cert=True`` with ``probe_endpoint=False``.
    """
    if verify_dane_cert and not probe_endpoint:
        raise ValueError("verify_dane_cert needs probe_endpoint=True (it connects to the endpoint)")
    logger.info("Verifying agent DNS records", fqdn=fqdn)

    result = VerifyResult(fqdn=fqdn)

    # 1. Check SVCB record exists and is valid
    svcb_data = await _check_svcb_record(fqdn)
    if svcb_data:
        result.record_exists = True
        result.svcb_valid = svcb_data.get("valid", False)
        target = svcb_data.get("target")
        port = svcb_data.get("port", 443)
    else:
        target = None
        port = None

    # 2. Check DNSSEC validation (with detail)
    dnssec_detail = await _check_dnssec_detail(fqdn)
    result.dnssec_detail = dnssec_detail
    result.dnssec_valid = dnssec_detail.validated
    resolvers = current_nameservers()
    if resolvers:
        result.dnssec_note += f" (resolver: {', '.join(resolvers)})"

    # 3. Check DANE/TLSA (if target is available)
    # Per IETF draft Section 4.4.1, DANE TLSA SHOULD be used to bind
    # endpoint certificates to DNSSEC-validated names.
    if target:
        result.dane_valid = await _check_dane(target, port, verify_cert=verify_dane_cert)

        # Update dane_note based on actual check performed
        if result.dane_valid is None:
            result.dane_note = "No TLSA record configured (DANE not enabled for this endpoint)"
        elif verify_dane_cert:
            if result.dane_valid:
                result.dane_note = "DANE certificate matching verified (TLSA 3 1 1 recommended)"
            else:
                result.dane_note = (
                    "DANE certificate mismatch — endpoint cert does not match TLSA record"
                )
        else:
            result.dane_note = (
                "TLSA record exists (advisory check only; "
                "use verify_dane_cert=True for full certificate matching)"
            )

        # DANE without DNSSEC carries no integrity guarantee — RFC 6698
        # §10.1 and draft-02 §Security Considerations both treat TLSA
        # without a validated chain as untrustworthy. Demote the outcome
        # to None (DANE state unknown), not just append to the note, so
        # downstream consumers — including security_score — don't credit
        # a TLSA record that hasn't been DNSSEC-validated.
        if result.dane_valid is not None and not result.dnssec_valid:
            result.dane_note += (
                " ⚠ DNSSEC not validated — DANE requires DNSSEC to be "
                "trustworthy; demoting DANE outcome to unknown"
            )
            result.dane_valid = None

    result.endpoint_probed = probe_endpoint
    if not probe_endpoint:
        logger.debug("Endpoint probe disabled", fqdn=fqdn)

    # 4. Check endpoint reachability
    if probe_endpoint and target and port:
        endpoint_result = await _check_endpoint(target, port)
        result.endpoint_reachable = endpoint_result.get("reachable", False)
        result.endpoint_latency_ms = endpoint_result.get("latency_ms")

    # 5. Check TLS detail
    if probe_endpoint and target and port:
        result.tls_detail = await _check_tls(target, port)

    # 6. Compare cap-sha256 with the descriptor actually served. A mismatch
    # means a compliant consumer refuses the record (draft-02 §6.1), so it
    # withholds the SVCB points in security_score and rates the record
    # Poor. No pin, or a pin that could not be checked, is reported but does
    # not change the score.
    if svcb_data and not fetch_descriptors:
        pinned = [p for p in svcb_data.get("cap_pins", []) if p.get("cap_sha256")]
        if pinned:
            result.cap_sha256_status = "unverified"
            result.cap_sha256_note = (
                "cap-sha256 published; descriptor not fetched (fetch_descriptors=False)"
            )
        else:
            result.cap_sha256_status = "absent"
            result.cap_sha256_note = "No cap-sha256 published; descriptor integrity not pinned"
    elif svcb_data:
        result.cap_sha256_status, result.cap_sha256_note = await _check_cap_pins(
            svcb_data.get("cap_pins", [])
        )

    logger.info(
        "Verification complete",
        fqdn=fqdn,
        score=result.security_score,
        rating=result.security_rating,
    )

    return result


async def _check_svcb_record(fqdn: str) -> dict | None:
    """
    Check if SVCB record exists and is valid.

    Returns dict with target, port, and validity info, or None if not found.
    """
    try:
        from dns_aid.core.discoverer import _rrset_owner

        resolver = make_resolver()

        # Query SVCB record
        try:
            answers = await resolver.resolve(fqdn, "SVCB")
        except dns.resolver.NoAnswer:
            # Try HTTPS record as fallback
            try:
                answers = await resolver.resolve(fqdn, "HTTPS")
            except dns.resolver.NoAnswer:
                logger.debug("No SVCB/HTTPS record found", fqdn=fqdn)
                return None

        # Lowest SvcPriority first (RFC 9460 §2.4.1) so the record reported
        # does not depend on the order the resolver returned the RRset in.
        ordered = sorted(answers, key=lambda r: r.priority)
        # The name the answer was found at: the canonical name when a CNAME
        # was followed, else the queried name. Same helper as discovery, so
        # verify and discover agree on what a TargetName of "." stands for.
        owner = _rrset_owner(answers, fqdn)
        pins = _cap_pins(ordered, owner)
        for rdata in ordered:
            target = str(rdata.target).rstrip(".")
            if not target and rdata.priority > 0:
                # RFC 9460 §2.5.2: in ServiceMode a TargetName of "." means
                # the record's owner name. In AliasMode (§2.5.1) "." means
                # "no service", so that case keeps the empty target and
                # stays invalid.
                target = owner

            # Extract port from params
            port = 443
            if hasattr(rdata, "params") and rdata.params:
                # Port param key is 3 in SVCB
                port_param = rdata.params.get(3)
                if port_param and hasattr(port_param, "port"):
                    port = port_param.port

            # SVCB is valid if it has a target
            is_valid = bool(target and target != ".")

            logger.debug(
                "SVCB record found",
                fqdn=fqdn,
                target=target,
                port=port,
                valid=is_valid,
            )

            return {
                "target": target,
                "port": port,
                "valid": is_valid,
                "priority": rdata.priority,
                "cap_pins": pins,
            }

    except dns.resolver.NXDOMAIN:
        logger.debug("FQDN does not exist", fqdn=fqdn)
    except Exception as e:
        logger.debug("SVCB query failed", fqdn=fqdn, error=str(e))

    return None


def _cap_pins(rdatas: list, owner: str) -> list[dict]:
    """``cap`` / ``cap-sha256`` / ``well-known`` of each ServiceMode rdata.

    ``owner`` is the owner name of the RRset the rdatas came from, which a
    TargetName of ``.`` stands for (see ``discoverer._rrset_owner``).
    """
    from dns_aid.core.discoverer import _parse_svcb_custom_params, _well_known_from_rdata

    pins = []
    for rdata in rdatas:
        # AliasMode carries no descriptor, and its "." means "no service"
        # (RFC 9460 §2.5.1), so it is never turned into a host here.
        if rdata.priority == 0:
            continue
        target = str(rdata.target).rstrip(".")
        if not target:
            # RFC 9460 §2.5.2: in ServiceMode a TargetName of "." means the
            # record's owner name. Without this the well-known URL had no
            # host, the pin came back "unverified" and a wrong pin kept the
            # full score.
            target = owner
        params = _parse_svcb_custom_params(str(rdata))
        pins.append(
            {
                "target": target,
                "cap": params.get("cap"),
                "cap_sha256": params.get("cap-sha256"),
                # Decoded from the raw SvcParam the way discovery does it
                # (plain string or a wk-01 length-prefixed list), so both
                # pick the same descriptor URL.
                "well_known": _well_known_from_rdata(rdata, target, params.get("well-known")),
            }
        )
    return pins


async def _check_cap_pins(pins: list[dict]) -> tuple[CapSha256Status, str]:
    """Compare every published ``cap-sha256`` with the descriptor served.

    Returns ``(status, note)``. Status is ``mismatch`` if any pin does not
    match, else ``unverified`` if any pin could not be checked, else
    ``match``; ``absent`` when no record carries ``cap-sha256``.
    """
    from dns_aid.core.cap_fetcher import check_cap_digest, descriptor_url

    pinned = [p for p in pins if p.get("cap_sha256")]
    if not pinned:
        return "absent", "No cap-sha256 published; descriptor integrity not pinned"

    outcomes: list[tuple[CapSha256Status, str]] = []
    for pin in pinned:
        url = descriptor_url(pin.get("cap"), pin.get("well_known"), pin["target"])
        expected = pin["cap_sha256"]
        if url is None:
            outcomes.append(("unverified", "cap-sha256 published but no https descriptor URL"))
            continue
        status, actual = await check_cap_digest(url, expected)
        if status == "match":
            outcomes.append(("match", f"cap-sha256 matches {url}"))
        elif status == "mismatch":
            outcomes.append(
                (
                    "mismatch",
                    f"cap-sha256 mismatch for {url}: published {expected}, served {actual}",
                )
            )
        else:
            outcomes.append(("unverified", f"cap-sha256 not checked: could not fetch {url}"))

    wanted: CapSha256Status
    for wanted in ("mismatch", "unverified", "match"):
        notes = [n for st, n in outcomes if st == wanted]
        if notes:
            return wanted, "; ".join(notes)
    return "absent", ""  # unreachable


def _response_carries_rrsig(response) -> bool:
    """Whether the answer section carried RRSIG records.

    Diagnostic only, never a trust signal. Seeing an RRSIG proves the zone
    signs its records; it proves nothing about whether *this* answer is
    authentic, because an attacker able to spoof the answer can spoof an RRSIG
    beside it. Only a validating resolver's AD flag (or full chain validation)
    can speak to authenticity.

    Its value is telling two very different situations apart when the AD flag
    is absent: a genuinely unsigned zone, versus a signed zone behind a
    resolver that does not validate. The first is the zone owner's problem, the
    second is the caller's, and reporting both as "unvalidated" left an
    operator no way to know which one they had.
    """
    try:
        for rrset in getattr(response, "answer", []) or []:
            if rrset.rdtype == dns.rdatatype.RRSIG or getattr(rrset, "covers", None):
                return True
    except Exception:  # nosec B110 — diagnostic only; never gates a trust decision
        pass
    return False


async def _check_dnssec(fqdn: str) -> bool:
    """
    Check if DNSSEC is validated for the FQDN.

    Thin wrapper over :func:`_check_dnssec_with_evidence`, kept so the existing
    contract (a single bool driving ``require_dnssec`` and ``min_dnssec``) is
    unchanged.

    Limitation: This only checks the AD (Authenticated Data) flag in the DNS
    response from the configured recursive resolver. It does NOT perform
    independent DNSSEC chain validation (DNSKEY → DS → RRSIG). The AD flag
    is only trustworthy if the path to the resolver is secured (e.g., via
    localhost or DoT/DoH). A resolver on an untrusted network could spoof
    the AD flag.

    Returns True if DNSSEC AD (Authenticated Data) flag is set.
    """
    validated, _signed = await _check_dnssec_with_evidence(fqdn)
    return validated


async def _check_dnssec_with_evidence(fqdn: str) -> tuple[bool, bool]:
    """Check DNSSEC and report what evidence was seen.

    Returns ``(validated, zone_signs_records)``. The first is the AD flag and
    is the only value any trust decision may use. The second records whether
    RRSIGs appeared in the response, which distinguishes an unsigned zone from
    a signed zone behind a non-validating resolver.

    Both come from one query: the DO bit is already set, so the RRSIGs are in
    the response we fetch regardless.
    """
    signed = False
    try:
        resolver = make_resolver()

        # Enable DNSSEC validation
        resolver.use_edns(edns=0, ednsflags=dns.flags.DO)

        # Query with DNSSEC
        try:
            answer = await resolver.resolve(fqdn, "SVCB")
            signed = _response_carries_rrsig(answer.response)

            # Check AD (Authenticated Data) flag in response
            if hasattr(answer.response, "flags"):
                ad_flag = answer.response.flags & dns.flags.AD
                if ad_flag:
                    logger.debug("DNSSEC validated", fqdn=fqdn)
                    return True, signed

        except dns.resolver.NoAnswer:
            # Try TXT as fallback for DNSSEC check
            try:
                answer = await resolver.resolve(fqdn, "TXT")
                signed = signed or _response_carries_rrsig(answer.response)
                if hasattr(answer.response, "flags"):
                    ad_flag = answer.response.flags & dns.flags.AD
                    if ad_flag:
                        logger.debug("DNSSEC validated via TXT", fqdn=fqdn)
                        return True, signed
            except Exception as txt_exc:
                logger.debug("DNSSEC TXT fallback failed", fqdn=fqdn, error=type(txt_exc).__name__)

    except Exception as e:
        logger.debug("DNSSEC check failed", fqdn=fqdn, error=str(e))

    # Note: Many domains don't have DNSSEC enabled
    # This is not necessarily an error
    logger.debug("DNSSEC not validated", fqdn=fqdn, zone_signs_records=signed)
    return False, signed


# DNSSEC algorithm number → name mapping (RFC 8624)
_DNSSEC_ALGORITHM_MAP: dict[int, str] = {
    1: "RSAMD5",
    3: "DSA",
    5: "RSASHA1",
    6: "DSA-NSEC3-SHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    12: "ECC-GOST",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
}

# Algorithm strength classifications per RFC 8624 recommendations
_ALGORITHM_STRENGTH: dict[str, str] = {
    "RSAMD5": "weak",
    "DSA": "weak",
    "RSASHA1": "weak",
    "DSA-NSEC3-SHA1": "weak",
    "RSASHA1-NSEC3-SHA1": "weak",
    "RSASHA256": "acceptable",
    "RSASHA512": "acceptable",
    "ECC-GOST": "acceptable",
    "ECDSAP256SHA256": "strong",
    "ECDSAP384SHA384": "strong",
    "ED25519": "strong",
    "ED448": "strong",
}


async def _is_zone_apex(resolver: dns.asyncresolver.Resolver, name: str) -> bool | None:
    """
    Return whether ``name`` owns an SOA record, i.e. is the apex of a zone.

    True if it does. False only when the DNS says so: the name has no SOA
    (NoAnswer), does not exist (NXDOMAIN), or is an alias. None when the
    query failed in any other way (timeout, SERVFAIL), because then the
    answer is unknown.

    A CNAME at ``name`` makes the resolver follow it, so the SOA in the
    answer can belong to the target zone. Only an SOA owned by ``name``
    itself makes it an apex.
    """
    try:
        answer = await resolver.resolve(name, "SOA")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return False
    except Exception:
        return None
    return answer.rrset is not None and answer.rrset.name == dns.name.from_text(name)


async def _check_dnssec_detail(fqdn: str) -> DNSSECDetail:
    """
    Check DNSSEC validation and extract granular detail for trust scoring.

    Finds the apex of the agent's own zone, then extracts the algorithm
    from its DNSKEY records, checks it for NSEC3, measures chain depth by
    walking DS records from it towards the root, and checks the AD flag.

    Returns:
        DNSSECDetail with populated fields.
    """
    detail = DNSSECDetail()

    try:
        resolver = make_resolver()
        resolver.use_edns(edns=0, ednsflags=dns.flags.DO)

        # Check AD flag on SVCB (or TXT fallback)
        answer = None
        try:
            answer = await resolver.resolve(fqdn, "SVCB")
        except dns.resolver.NoAnswer:
            with contextlib.suppress(Exception):
                answer = await resolver.resolve(fqdn, "TXT")

        if answer and hasattr(answer.response, "flags"):
            ad_flag = bool(answer.response.flags & dns.flags.AD)
            detail.ad_flag = ad_flag
            detail.validated = ad_flag

        # DNSKEY, NSEC3PARAM and DS describe the agent's own zone, so find its
        # apex first: the closest enclosing name that owns an SOA record.
        # Taking them from whichever ancestor answers first reports a parent
        # zone's DNSSEC (often the TLD's) as the agent's (#306). If an SOA
        # query fails, that name may be the apex, so stop and report nothing
        # rather than walk on and report a parent zone.
        parts = fqdn.rstrip(".").split(".")
        names = [".".join(parts[i:]) for i in range(len(parts))]
        apex_index: int | None = None
        for i, name in enumerate(names):
            is_apex = await _is_zone_apex(resolver, name)
            if is_apex is None:
                break
            if is_apex:
                apex_index = i
                break

        if apex_index is not None:
            apex = names[apex_index]

            # Algorithm from the DNSKEY records at the apex (none if unsigned)
            with contextlib.suppress(Exception):
                dnskey_answer = await resolver.resolve(apex, "DNSKEY")
                for rdata in dnskey_answer:
                    alg_num = rdata.algorithm
                    algorithm_name = _DNSSEC_ALGORITHM_MAP.get(alg_num, f"UNKNOWN({alg_num})")
                    detail.algorithm = algorithm_name
                    detail.algorithm_strength = _ALGORITHM_STRENGTH.get(algorithm_name, "unknown")
                    break  # Use first DNSKEY found

            # NSEC3 in use if the apex has an NSEC3PARAM record
            with contextlib.suppress(Exception):
                await resolver.resolve(apex, "NSEC3PARAM")
                detail.nsec3_present = True

            # Chain depth: DS links from the agent's zone up towards the root.
            # Names between zone cuts are skipped; the count stops at the first
            # zone with no DS, since an unsigned delegation breaks the chain
            # and a signed zone above it is not part of the agent's chain.
            # It also stops where a zone cut cannot be confirmed (SOA query
            # failed), so the depth counts only links that were seen.
            chain_depth = 0
            for i in range(apex_index, len(names)):
                name = names[i]
                if i > apex_index:
                    is_apex = await _is_zone_apex(resolver, name)
                    if is_apex is None:
                        break
                    if not is_apex:
                        continue
                try:
                    await resolver.resolve(name, "DS")
                except Exception:  # no DS here: the chain ends
                    break
                chain_depth += 1
            detail.chain_depth = chain_depth

        detail.chain_complete = detail.chain_depth > 0 and detail.ad_flag

    except Exception as e:
        logger.debug("DNSSEC detail check failed", fqdn=fqdn, error=str(e))

    return detail


async def _check_tls(target: str, port: int) -> TLSDetail:
    """
    Connect to target:port via TLS and extract connection detail.

    Extracts TLS version, cipher suite, certificate validity,
    days remaining on cert, and checks for HSTS header.

    Returns:
        TLSDetail with populated fields.
    """
    detail = TLSDetail()

    try:
        ctx = ssl.create_default_context()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                await _guarded_dial_host(target, port, enforce_ports=False),
                port,
                ssl=ctx,
                server_hostname=target,
            ),
            timeout=10.0,
        )

        try:
            ssl_object = writer.get_extra_info("ssl_object")
            if ssl_object:
                detail.connected = True

                # TLS version
                detail.tls_version = ssl_object.version()

                # Cipher suite
                cipher_info = ssl_object.cipher()
                if cipher_info:
                    detail.cipher_suite = cipher_info[0]

                # Certificate info
                cert = ssl_object.getpeercert()
                if cert:
                    detail.cert_valid = True
                    # Calculate days remaining from notAfter
                    not_after = cert.get("notAfter")
                    if not_after:
                        try:
                            from datetime import datetime

                            # Parse SSL date format: 'Mon DD HH:MM:SS YYYY GMT'
                            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            expiry = expiry.replace(tzinfo=UTC)
                            now = datetime.now(UTC)
                            days_remaining = (expiry - now).days
                            detail.cert_days_remaining = days_remaining
                            if days_remaining < 0:
                                detail.cert_valid = False
                        except (ValueError, TypeError) as exc:
                            logger.debug(
                                "Could not parse certificate expiry",
                                error=type(exc).__name__,
                            )
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), timeout=DANE_SHUTDOWN_TIMEOUT)

        # Check HSTS via HTTP request. Guarded like the dial above: target and
        # port come off a forgeable record, and an httpx call is as much a sink
        # as a raw socket.
        try:
            hsts_host = await _guarded_dial_host(target, port, enforce_ports=False)
            async with httpx.AsyncClient(timeout=5.0, verify=True) as client:
                response = await client.head(
                    f"https://{_url_host(hsts_host)}:{port}/",
                    extensions={"sni_hostname": target},
                    headers={"Host": f"{target}:{port}"},
                )
                hsts_header = response.headers.get("strict-transport-security")
                if hsts_header:
                    detail.hsts_enabled = True
                    # Extract max-age
                    for part in hsts_header.split(";"):
                        part = part.strip()
                        if part.lower().startswith("max-age="):
                            with contextlib.suppress(ValueError, IndexError):
                                detail.hsts_max_age = int(part.split("=", 1)[1])
        except Exception:
            pass  # HSTS check is best-effort

    except Exception as e:
        logger.debug("TLS detail check failed", target=target, port=port, error=str(e))

    return detail


async def _check_dane(target: str, port: int, *, verify_cert: bool = False) -> bool | None:
    """
    Check DANE/TLSA record for the endpoint.

    When ``verify_cert`` is False (default), this only checks whether a TLSA
    record exists in DNS.  When True, it additionally connects to the endpoint
    via TLS, retrieves the certificate, and compares its digest against the
    TLSA association data.

    Every association in the RRset is tried: the certificate is valid if it
    matches ANY of them (RFC 6698; RFC 7671 Section 5.1). This is what allows a
    certificate rollover to publish the outgoing and incoming pins side by side
    (RFC 7671 Section 8.1) without verification depending on RRset ordering.

    Args:
        target: Hostname of the endpoint.
        port: Port number.
        verify_cert: If True, perform full certificate matching against TLSA.

    Returns:
        True if TLSA record exists (and, with ``verify_cert``, some association
        matched the presented certificate)
        False if TLSA records exist and EVERY association was compared and
        none matched (verify_cert=True)
        None if no TLSA record is configured, or none could be evaluated
        because every comparison errored -- unknown, not a mismatch
    """
    # TLSA record format: _port._tcp.hostname
    tlsa_fqdn = f"_{port}._tcp.{target}"

    try:
        resolver = make_resolver()
        # Ask for the DNSSEC records so the AD flag on the reply is meaningful.
        resolver.use_edns(0, dns.flags.DO, 4096)
        answers = await resolver.resolve(tlsa_fqdn, "TLSA")

        # RFC 6698 Section 4.1 and Section 10.1: the TLSA RRset ITSELF must be
        # DNSSEC-validated. Unauthenticated TLSA data offers no integrity
        # guarantee, so a match against it proves nothing.
        #
        # This used to be gated on the agent's SVCB owner name instead, which is
        # a different name in a different zone whenever the target is off-zone.
        # A signed zone pointing at an unsigned CDN -- pay.trusted.com ->
        # edge.cdn-provider.net -- let anyone who could forge the CDN zone serve
        # a TLSA pinning their own certificate and collect dane_verified=True,
        # because the gate was checking trusted.com. The gate has to travel with
        # the data it is authenticating.
        tlsa_authenticated = bool(answers.response.flags & dns.flags.AD)

        # A TLSA RRset may hold several associations and the certificate is
        # valid if it matches ANY of them (RFC 6698; RFC 7671 Section 5.1).
        # Publishing two associations is precisely how a key or certificate
        # rollover is staged (RFC 7671 Section 8.1) -- the outgoing and
        # incoming pins overlap for the duration. Returning on the first
        # non-match would make the outcome depend on RRset ordering, which is
        # not stable, and would break rollovers; so a non-match advances to the
        # next association and only an exhausted RRset is a failure.
        associations = list(answers)
        if not associations:
            return None

        if not verify_cert:
            # Advisory mode asks "is DANE configured here", not "does this
            # certificate match", so the AD flag does not gate it. Applying the
            # authentication gate first collapsed a correctly DANE-configured
            # host behind a non-validating resolver into the same None as a host
            # publishing no TLSA at all -- the very ambiguity `dnssec_signed`
            # was added to eliminate for DNSSEC. Existence is the whole answer,
            # so nothing is dialled.
            logger.debug(
                "TLSA record found",
                fqdn=tlsa_fqdn,
                count=len(associations),
                dnssec_authenticated=tlsa_authenticated,
            )
            return True

        # From here the answer is a trust decision about a certificate, so the
        # TLSA RRset ITSELF must be DNSSEC-validated (RFC 6698 Section 4.1 and
        # Section 10.1). Unauthenticated TLSA data offers no integrity
        # guarantee, so a match against it proves nothing.
        #
        # The gate used to be on the agent's SVCB owner name instead, which is a
        # different name in a different zone whenever the target is off-zone. A
        # signed zone pointing at an unsigned CDN -- pay.trusted.com ->
        # edge.cdn-provider.net -- let anyone who could forge the CDN zone serve
        # a TLSA pinning their own certificate and collect dane_verified=True,
        # because the gate was checking trusted.com. The gate has to travel with
        # the data it is authenticating.
        if not tlsa_authenticated:
            logger.warning(
                "TLSA RRset is not DNSSEC-authenticated; DANE result is unknown",
                fqdn=tlsa_fqdn,
            )
            return None

        # Verdict model, written before the code because the previous
        # incremental versions each got a different corner wrong.
        #
        #   usable        association this verifier can actually evaluate
        #   matched       some usable association matched the certificate
        #   refuted       a usable association was compared and did not match
        #   unevaluated   a usable association could not be compared at all
        #
        #   matched                      -> True
        #   not matched, unevaluated > 0 -> None   (one of them might have matched)
        #   not matched, refuted > 0     -> False
        #   nothing usable               -> None   (as if no TLSA were published)
        #
        # An unevaluated association can never produce False, because a
        # verdict of "this certificate does not match" must mean every usable
        # association was actually checked.
        usable = [r for r in associations if _is_usable_association(r.usage, r.selector, r.mtype)]
        skipped = len(associations) - len(usable)
        if skipped:
            logger.debug(
                "ignoring TLSA associations this verifier cannot evaluate",
                fqdn=tlsa_fqdn,
                skipped=skipped,
            )
        if not usable:
            # Every association pinned a trust anchor or used a code point we
            # do not implement. RFC 7671 Section 5.1 makes those unusable, which
            # leaves nothing to check -- the same position as no TLSA record.
            logger.warning("no usable TLSA association published", fqdn=tlsa_fqdn)
            return None

        unevaluated = 0
        if len(usable) > MAX_TLSA_ASSOCIATIONS:
            # RRset size is attacker-influenceable. Comparison is in-memory, so
            # this bounds CPU rather than connections. Records dropped here were
            # never compared, so they count as unevaluated and can only ever
            # soften the verdict to None -- never harden it to False.
            unevaluated += len(usable) - MAX_TLSA_ASSOCIATIONS
            logger.warning(
                "TLSA RRset truncated for evaluation",
                fqdn=tlsa_fqdn,
                total=len(usable),
                evaluated=MAX_TLSA_ASSOCIATIONS,
            )
            usable = usable[:MAX_TLSA_ASSOCIATIONS]

        # Usage 1 (PKIX-EE) and usage 3 (DANE-EE) both pin the end-entity
        # certificate, so ONE retrieval serves every association. Usage 1 only
        # adds the requirement that the certificate also pass PKIX. Fetching per
        # association turned one hung endpoint into one hang per record, and
        # fetching per mode let an attacker who reset the second connection
        # downgrade a definite mismatch to "unknown".
        try:
            der_cert = await _fetch_peer_cert(target, port, pkix=False)
        except Exception as e:  # noqa: BLE001 - any retrieval failure is unknown
            logger.warning("DANE certificate retrieval failed", fqdn=tlsa_fqdn, error=str(e))
            return None

        # PKIX status is probed lazily: only if a usage-1 association is present
        # and nothing has matched without it. Most deployments publish DANE-EE
        # only, so this costs no second connection at all.
        pkix_ok: bool | None = None
        pkix_probed = False
        pkix_der: bytes | None = None

        async def _pkix_status() -> bool | None:
            """True/False when determinable, None when it could not be decided."""
            nonlocal pkix_ok, pkix_probed, pkix_der
            if pkix_probed:
                return pkix_ok
            pkix_probed = True
            try:
                # Keep the certificate, not just the outcome. The pin was matched
                # on a separate connection, and only comparing both against the
                # same DER proves one certificate did both jobs.
                pkix_der = await _fetch_peer_cert(target, port, pkix=True)
                pkix_ok = True
            except ssl.SSLCertVerificationError as e:
                # The peer's certificate did not validate. This is NOT reported
                # as a definite negative: the same exception covers a missing or
                # empty local trust store and clock skew, so treating it as
                # proof about the peer would report every PKIX-usage record as a
                # mismatch on a container without CA certificates.
                logger.warning(
                    "certificate did not pass PKIX validation; "
                    "treating usage-1 associations as unevaluated",
                    fqdn=tlsa_fqdn,
                    error=str(e),
                )
                pkix_ok = None
            except Exception as e:  # noqa: BLE001 - transport failure is unknown
                logger.warning("PKIX probe failed", fqdn=tlsa_fqdn, error=str(e))
                pkix_ok = None
            return pkix_ok

        refuted = 0
        for rdata in usable:
            try:
                cert_match = _association_matches(der_cert, rdata.selector, rdata.mtype, rdata.cert)
            except Exception as e:  # noqa: BLE001 - malformed association data
                logger.warning(
                    "TLSA association could not be evaluated",
                    fqdn=tlsa_fqdn,
                    usage=rdata.usage,
                    selector=rdata.selector,
                    mtype=rdata.mtype,
                    error=str(e),
                )
                unevaluated += 1
                continue

            if not cert_match:
                # Deliberately refuted, not unevaluated, even for usage 1 where
                # the authoritative certificate is the one that chained.
                #
                # Probing PKIX on a miss and letting the second connection
                # rescue the association would let a hostile endpoint downgrade
                # a mismatch to unknown by resetting that connection -- and
                # False is the only DANE outcome an operator alerts on. A split
                # or mid-rollover deployment can therefore see a spurious False,
                # which is a fail-safe false alarm; the alternative is suppressed
                # detection. See test_a_second_connection_cannot_be_used_to_
                # downgrade_a_mismatch.
                refuted += 1
                continue

            if rdata.usage == 1:
                # PKIX-EE: the pin matches, but the certificate must also chain.
                if await _pkix_status() is not True:
                    unevaluated += 1
                    continue
                # RFC 6698 section 2.1.1 binds ONE end-entity certificate: the
                # same certificate must match the association and pass PKIX. The
                # pin was matched on the unverified connection and the chain
                # proved on a second, verified one, so a multi-homed or mid-
                # rollover endpoint could satisfy each half with a different
                # certificate and collect a pass for neither. Compare the pin
                # against the certificate that actually chained.
                try:
                    same_cert = pkix_der is not None and _association_matches(
                        pkix_der, rdata.selector, rdata.mtype, rdata.cert
                    )
                except Exception as e:  # noqa: BLE001 - malformed association data
                    logger.warning(
                        "usage-1 re-comparison could not be evaluated",
                        fqdn=tlsa_fqdn,
                        error=str(e),
                    )
                    unevaluated += 1
                    continue
                if not same_cert:
                    # Unevaluated, not refuted. Two observations of a load-
                    # balanced endpoint are not proof about one server, so this
                    # cannot conclude -- it only withholds the pass.
                    logger.warning(
                        "usage-1 association matched an unvalidated certificate but not "
                        "the one that passed PKIX; treating as unevaluated",
                        fqdn=tlsa_fqdn,
                    )
                    unevaluated += 1
                    continue

            logger.info("DANE certificate match verified", fqdn=tlsa_fqdn, usage=rdata.usage)
            return True

        if unevaluated:
            logger.warning(
                "DANE verification inconclusive",
                fqdn=tlsa_fqdn,
                unevaluated=unevaluated,
                refuted=refuted,
            )
            return None

        logger.warning(
            "DANE certificate mismatch (no TLSA association matched)",
            fqdn=tlsa_fqdn,
            refuted=refuted,
        )
        return False

    except dns.resolver.NXDOMAIN:
        logger.debug("No TLSA record (DANE not configured)", fqdn=tlsa_fqdn)
    except dns.resolver.NoAnswer:
        logger.debug("No TLSA record", fqdn=tlsa_fqdn)
    except Exception as e:
        logger.debug("TLSA query failed", fqdn=tlsa_fqdn, error=str(e))

    return None  # Not configured


# A TLSA RRset is attacker-influenceable and a TCP answer can carry hundreds of
# associations. The peer certificate does not vary between them -- only the
# usage field selects which of two TLS contexts retrieves it -- so the
# certificate is fetched at most once per mode and every association is then
# compared in memory. Fetching per association turned one hung connection into
# one hang per record.
DANE_CONNECT_TIMEOUT = 10.0
DANE_SHUTDOWN_TIMEOUT = 5.0
MAX_TLSA_ASSOCIATIONS = 32

# Ports the DANE probe will dial. target AND port both come off a forgeable SVCB
# record, so a host-only SSRF guard still let discovery complete a TLS handshake
# to any public host on any port, at MAX_CONCURRENT_DANE fan-out, from the
# victim's address -- a distributed port scanner attributed to every consumer
# that resolves the attacker's zone, with refused-vs-timeout as the oracle.
#
# Allow-list rather than block-list, the same lesson the IP predicate taught:
# enumerating the bad values missed CGNAT and multicast. Override with
# DNS_AID_DANE_ALLOWED_PORTS as a comma-separated list, or "any" to disable.
_DEFAULT_DANE_PORTS = frozenset({443, 853, 8443})


def _effective_dane_ports() -> frozenset[int]:
    """The port set actually in force, so error messages do not lie."""
    raw = os.environ.get("DNS_AID_DANE_ALLOWED_PORTS", "").strip()
    if raw and raw.lower() != "any":
        try:
            return frozenset(int(p) for p in raw.split(",") if p.strip())
        except ValueError:
            return _DEFAULT_DANE_PORTS
    return _DEFAULT_DANE_PORTS


def _dane_port_allowed(port: int) -> bool:
    raw = os.environ.get("DNS_AID_DANE_ALLOWED_PORTS", "").strip()
    if raw.lower() == "any":
        return True
    if raw:
        try:
            return port in {int(p) for p in raw.split(",") if p.strip()}
        except ValueError:
            logger.warning("DNS_AID_DANE_ALLOWED_PORTS is malformed; using the default set")
    return port in _DEFAULT_DANE_PORTS


async def _guarded_dial_host(target: str, port: int, *, enforce_ports: bool = True) -> str:
    """Vet a target/port pair and return the address that was approved.

    Both come verbatim off a forgeable SVCB record. The DANE probe below already
    refuses non-public addresses and off-list ports; `_check_tls` and
    `_check_endpoint` in this same file did not, so `dns-aid verify` and the MCP
    verify tool would dial any host on any port from the consumer's network. The
    guard belongs on every dial that takes its destination from a record, not
    just the one that was reviewed.
    """
    return (await _guarded_dial_hosts(target, port, enforce_ports=enforce_ports))[0]


async def _guarded_dial_hosts(target: str, port: int, *, enforce_ports: bool = True) -> list[str]:
    """Every vetted address for a target/port pair, in preference order.

    All of them passed the same range check, so dialling any is exactly as safe
    as dialling the first. Recording only the first removed the multi-address
    fallback the HTTP stack used to provide: ``getaddrinfo(AF_UNSPEC)`` applies
    no ``AI_ADDRCONFIG``, so a dual-stack target returns its AAAA first even on
    a client with no IPv6 route, and a probe that pinned that one literal
    reported a healthy agent as unreachable. Same exposure for any multi-homed
    host whose first address is transiently down.
    """
    from dns_aid.utils.url_safety import validate_fetch_url_async, vetted_ips_for

    # enforce_ports=False for the reachability probes. There the port comes from
    # the record's own SVCB and an agent on 8080 or 9000 is an ordinary
    # deployment, so refusing it would report a healthy endpoint as unreachable.
    # The address guard below still blocks every internal destination, which is
    # what the port list was really protecting.
    if enforce_ports and not _dane_port_allowed(port):
        raise ConnectionError(
            f"probe refused for port {port}; allowed {sorted(_effective_dane_ports())} "
            "(override with DNS_AID_DANE_ALLOWED_PORTS)"
        )
    probe_url = f"https://{target}:{port}/"
    await validate_fetch_url_async(probe_url)
    pinned = vetted_ips_for(probe_url)
    if not pinned:
        # Fail-open by design (an allow-listed host records no pin), but never
        # silently: dialling the name re-resolves, which is the window the pin
        # closes, and an attacker can force the pin's eviction.
        logger.debug("no vetted address pinned; dialling by name", target=target, port=port)
        return [target]
    return pinned


def _url_host(dial_host: str) -> str:
    """Bracket a bare IPv6 literal for use in a URL authority (RFC 3986 §3.2.2).

    ``asyncio.open_connection`` wants the bare form and a URL does not, so the
    two consumers of :func:`_guarded_dial_host` need different spellings.
    Interpolating an unbracketed ``2606:4700::6810:85e5`` produced
    ``https://2606:4700::6810:85e5:443/health``, which httpx rejects outright
    (``InvalidURL: Invalid port``) -- so every probe against an IPv6-only
    endpoint raised, and `dns-aid verify` reported a healthy agent as
    unreachable. ``url_safety.safe_fetch_bytes`` already does this; the probes
    in this module were the two call sites that dropped it.
    """
    return f"[{dial_host}]" if ":" in dial_host else dial_host


async def _fetch_peer_cert(target: str, port: int, *, pkix: bool) -> bytes:
    """Retrieve the peer certificate once, in DER form.

    ``pkix`` selects the retrieval mode. PKIX-TA(0) / PKIX-EE(1) additionally
    require normal PKIX and hostname validation. DANE-TA(2) / DANE-EE(3) do not
    chain to a public CA -- that is the point of DANE -- so the certificate is
    retrieved without that enforcement before the association is compared.
    """

    # Every other network sink in this package validates before dialling
    # (jwks, cap_fetcher, a2a_card, http_index, catalog_pointer). This one did
    # not, and target/port come verbatim off a forgeable SVCB record -- so DANE
    # was a blind internal port scanner: 169.254.169.254 and RFC1918 were
    # reachable, with an immediate-refusal versus 10s-timeout latency oracle,
    # at MAX_CONCURRENT_DANE fan-out and two connections per agent.
    #
    # A forged answer is not even required: a publisher who DNSSEC-signs their
    # own _443._tcp.<name> and points <name> at a metadata address passes the
    # TLSA authenticity gate legitimately.
    #
    # The caller maps a raised exception to None (unknown), which is the right
    # verdict for an endpoint we decline to dial.

    dial_hosts = await _guarded_dial_hosts(target, port)
    # Dial the address that was actually vetted. Connecting to the name would
    # resolve a second time, and only the first resolution was checked --
    # a one-second TTL flipping public to loopback between them retrieved an
    # internal service's certificate. server_hostname keeps SNI and, for
    # pkix=True, hostname verification pointed at the real name.
    if pkix:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    # Bound the connect. Without this a target that black-holes hangs the whole
    # verification, and _verify_agents_dane walks agents sequentially. Each
    # vetted address gets its own budget, and only a transport failure advances
    # to the next: a TLS rejection is the peer's real answer.
    writer = None
    for index, dial_host in enumerate(dial_hosts):
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(dial_host, port, ssl=ctx, server_hostname=target),
                timeout=DANE_CONNECT_TIMEOUT,
            )
            break
        except (OSError, TimeoutError) as e:
            if index + 1 >= len(dial_hosts):
                raise
            logger.debug(
                "vetted address unreachable; trying the next one",
                target=target,
                port=port,
                address=dial_host,
                error=str(e),
            )
    if writer is None:
        # Unreachable: the loop above either breaks with a writer or re-raises
        # on the last address. Stated rather than asserted, because an assert
        # is stripped under -O and this is the branch that would hand a None to
        # the block below.
        raise ConnectionError(f"no vetted address for {target}:{port} could be dialled")
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is None:
            raise ConnectionError("TLS transport exposed no ssl_object")
        der = ssl_object.getpeercert(binary_form=True)
        if not der:
            # getpeercert is typed bytes | None. mypy cannot catch this here
            # (no_strict_optional), and a None reaching the comparison either
            # raises or silently participates as a compared association
            # depending on the matching type.
            raise ConnectionError("peer presented no certificate")
        return der
    finally:
        # The certificate is already in hand, so teardown must not be able to
        # replace a successful return. StreamReaderProtocol.connection_lost sets
        # the exception on the close waiter, so a peer that sends RST instead of
        # close_notify made wait_closed re-raise out of this finally and threw
        # the result away -- letting a hostile endpoint suppress its own DANE
        # verdict. Teardown is also bounded here: wait_closed on a TLS transport
        # is otherwise governed by SSL_SHUTDOWN_TIMEOUT (30s), not by
        # DANE_CONNECT_TIMEOUT.
        writer.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), timeout=DANE_SHUTDOWN_TIMEOUT)


# RFC 6698 Section 2.1 defines the usable code points. RFC 7671 Section 5.1
# requires an association carrying anything else to be treated as unusable and
# ignored rather than evaluated, so an unrecognised value can neither satisfy
# nor fail the check.
# Usage 0 (PKIX-TA) and 2 (DANE-TA) pin a trust anchor somewhere in the chain.
# This verifier compares only the end-entity certificate, so it cannot evaluate
# them and must report them as unusable rather than as a mismatch -- declaring
# them usable made a conformant `2 1 1` deployment look like a failed check.
_USABLE_TLSA_USAGES = frozenset({1, 3})
_USABLE_TLSA_SELECTORS = frozenset({0, 1})
_USABLE_TLSA_MATCHING_TYPES = frozenset({0, 1, 2})


def _is_usable_association(usage: int, selector: int, mtype: int) -> bool:
    """Whether this association can be evaluated at all (RFC 7671 Section 5.1)."""
    return (
        usage in _USABLE_TLSA_USAGES
        and selector in _USABLE_TLSA_SELECTORS
        and mtype in _USABLE_TLSA_MATCHING_TYPES
    )


def _association_matches(der_cert: bytes, selector: int, mtype: int, tlsa_data: bytes) -> bool:
    """Compare one TLSA association against an already-retrieved certificate.

    Pure and in-memory, so a large RRset costs CPU rather than connections.
    """
    if selector == 1:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from cryptography.x509 import load_der_x509_certificate

        cert_bytes = (
            load_der_x509_certificate(der_cert)
            .public_key()
            .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        )
    else:
        cert_bytes = der_cert

    if mtype == 1:
        computed = hashlib.sha256(cert_bytes).digest()
    elif mtype == 2:
        computed = hashlib.sha512(cert_bytes).digest()
    else:
        computed = cert_bytes

    return computed == tlsa_data


async def _match_dane_cert(
    target: str,
    port: int,
    usage: int,
    selector: int,
    mtype: int,
    tlsa_data: bytes,
) -> bool:
    """
    Connect to ``target:port`` via TLS and compare cert against TLSA data.

    Honors the TLSA certificate ``usage`` per RFC 6698: PKIX-TA(0) / PKIX-EE(1)
    additionally require the certificate to pass normal PKIX + hostname
    validation; DANE-TA(2) / DANE-EE(3) do NOT chain to a public CA (that is the
    point of DANE), so the peer certificate is retrieved WITHOUT PKIX/hostname
    enforcement before the TLSA association is compared.

    Args:
        target: Hostname to connect to.
        port: Port number.
        usage: TLSA usage — 0 = PKIX-TA, 1 = PKIX-EE, 2 = DANE-TA, 3 = DANE-EE.
        selector: TLSA selector — 0 = full cert, 1 = SubjectPublicKeyInfo.
        mtype: TLSA matching type — 0 = exact, 1 = SHA-256, 2 = SHA-512.
        tlsa_data: Certificate association data from the TLSA record.

    Returns:
        True if the presented certificate matches the TLSA record.
    """
    der_cert = await _fetch_peer_cert(target, port, pkix=usage not in (2, 3))
    return _association_matches(der_cert, selector, mtype, tlsa_data)


async def _check_endpoint(target: str, port: int) -> dict:
    """
    Check if endpoint is reachable.

    Returns dict with reachable status and latency.
    """
    endpoint = f"https://{target}:{port}"  # for reporting; the dial is pinned below

    try:
        # Same guard as every other probe in this module. Without it
        # `dns-aid verify` reached arbitrary host:port pairs from the
        # consumer's network on a record the attacker published.
        dial_hosts = await _guarded_dial_hosts(target, port, enforce_ports=False)

        start_time = time.perf_counter()

        async with httpx.AsyncClient(
            timeout=10.0,
            # A record-supplied URL must not be able to chain the probe onward.
            follow_redirects=False,
            verify=True,
        ) as client:
            # Each vetted address gets a full path sweep before the next is
            # tried. They all passed the same range check, and pinning only the
            # first reported a healthy multi-homed agent as unreachable whenever
            # the resolver's preferred address was unroutable from here -- an
            # AAAA on an IPv4-only client, most commonly, since
            # getaddrinfo(AF_UNSPEC) applies no AI_ADDRCONFIG.
            for dial_host in dial_hosts:
                # Try health endpoint first, then root
                for path in ["/health", "/.well-known/agent-card.json", "/"]:
                    try:
                        # Dial the vetted literal; the name rides in SNI and Host
                        # so certificate verification is unchanged. Resolving the
                        # name again here is what let a one-second TTL flip the
                        # destination between the guard and the connection.
                        response = await client.get(
                            f"https://{_url_host(dial_host)}:{port}{path}",
                            extensions={"sni_hostname": target},
                            headers={"Host": f"{target}:{port}"},
                        )
                        latency_ms = (time.perf_counter() - start_time) * 1000

                        if response.status_code < 500:
                            logger.debug(
                                "Endpoint reachable",
                                endpoint=endpoint,
                                path=path,
                                status=response.status_code,
                                latency_ms=f"{latency_ms:.2f}",
                            )
                            return {
                                "reachable": True,
                                "latency_ms": latency_ms,
                                "status_code": response.status_code,
                            }
                    except httpx.HTTPError:
                        continue

    except httpx.ConnectError as e:
        logger.debug("Endpoint connection failed", endpoint=endpoint, error=str(e))
    except httpx.TimeoutException:
        logger.debug("Endpoint timeout", endpoint=endpoint)
    except Exception as e:
        logger.debug("Endpoint check failed", endpoint=endpoint, error=str(e))

    return {"reachable": False}
