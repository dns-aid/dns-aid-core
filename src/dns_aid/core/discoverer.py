# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""
DNS-AID Discoverer: Query DNS to find AI agents.

This module handles discovering agents via DNS queries for SVCB and TXT
records as specified in IETF draft-mozleywilliams-dnsop-dnsaid-02.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hmac
import json
import os
import shlex
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlparse

import dns.asyncresolver
import dns.name
import dns.rdatatype
import dns.resolver
import structlog

from dns_aid.core.a2a_card import A2AAgentCard, fetch_agent_card
from dns_aid.core.cap_fetcher import fetch_cap_document
from dns_aid.core.catalog_pointer import PointerResolution, resolve_catalog_pointer_detail
from dns_aid.core.filters import apply_filters
from dns_aid.core.http_index import (
    HttpIndexAgent,
    _ard_domains_aligned,
    _ard_identity_domain,
    _name_from_urn,
    fetch_http_index_result_or_empty,
    is_on_domain,
)
from dns_aid.core.models import (
    CATALOG_ENDPOINT_SOURCES,
    AgentRecord,
    CapabilitySource,
    DiscoveryResult,
    DNSSECError,
    Protocol,
    TrustManifest,
)
from dns_aid.core.resolver import make_resolver, scoped_nameservers
from dns_aid.utils.validation import sanitize_discovered_capabilities

logger = structlog.get_logger(__name__)

# Per-agent total-time budget for descriptor (cap / well-known) fetch.
# Slightly above fetch_cap_document's default 10s HTTP timeout so a
# normal slow response still completes, but bounds pathological cases
# (DNS hangs, TLS handshake stalls, redirect chains). Cross-agent
# bulk discovery would otherwise serialize on the slowest endpoint.
_DESCRIPTOR_FETCH_BUDGET_SECONDS: float = 12.0


def _normalize_protocol(protocol: str | Protocol | None) -> Protocol | None:
    """Convert string protocol to Protocol enum if needed."""
    if isinstance(protocol, str):
        return Protocol(protocol.lower())
    return protocol


async def _execute_discovery(
    domain: str,
    protocol: Protocol | None,
    name: str | None,
    use_http_index: bool,
    query: str,
    *,
    allow_legacy: bool | None = None,
    verify_signatures: bool = False,
    trust_dnssec_pointers: bool = False,
) -> list[AgentRecord]:
    """Execute the appropriate discovery strategy and handle DNS errors."""
    try:
        if use_http_index:
            return await _discover_via_http_index(
                domain,
                protocol,
                name,
                verify_signatures=verify_signatures,
                trust_dnssec_pointers=trust_dnssec_pointers,
            )
        elif name and protocol:
            agent = await _query_single_agent(
                domain, name, protocol, allow_legacy=allow_legacy, strict_protocol=True
            )
            return [agent] if agent else []
        else:
            return await _discover_agents_in_zone(domain, protocol, allow_legacy=allow_legacy)
    except dns.resolver.NXDOMAIN:
        logger.debug("No DNS-AID records found", query=query)
    except dns.resolver.NoAnswer:
        logger.debug("No answer for query", query=query)
    except dns.resolver.NoNameservers:
        logger.error("No nameservers available", domain=domain)
    except Exception as e:
        logger.exception("DNS query failed", error=str(e))
    return []


# DANE runs one TLS handshake per agent. Bounded so a wide zone cannot open a
# socket per agent at once, and so discovery cannot outlive the MCP server's
# 120s per-call cap on a zone that publishes many endpoints.
MAX_CONCURRENT_DANE = 8
# The signature phase is bounded the same way. Its unit of work is a cached JWKS
# fetch per zone rather than a TLS handshake per agent, so it can run wider.
MAX_CONCURRENT_SIG_VERIFY = 16
SIG_VERIFY_BUDGET_SECONDS = 45.0
DANE_TOTAL_BUDGET_SECONDS = 60.0


def _dnssec_check_runs(
    *,
    require_dnssec: bool = False,
    min_dnssec: bool = False,
    verify_dane: bool = False,
    verify_signatures: bool = False,
) -> bool:
    """Whether discovery computes a per-agent DNSSEC verdict for these options.

    One predicate, three callers. ``_apply_post_discovery`` uses it to decide
    whether to run the check; the CLI and the MCP server use it to decide whether
    ``dnssec_validated`` carries a real answer or should be omitted as "not
    checked". The field is a plain bool defaulting to False, so emitting it when
    no check ran reports "not checked" as "failed validation".

    It lives here because the same boolean written out three times drifts the
    moment one copy changes: adding ``verify_signatures`` to the computation gate
    without touching the other two silently dropped a real verdict from both
    machine-readable surfaces.
    """
    return bool(require_dnssec or min_dnssec or verify_dane or verify_signatures)


async def _apply_post_discovery(
    agents: list[AgentRecord],
    require_dnssec: bool,
    enrich_endpoints: bool,
    verify_signatures: bool,
    domain: str,
    min_dnssec: bool = False,
    verify_dane: bool = False,
) -> bool:
    """Apply DNSSEC enforcement, endpoint enrichment, JWS + DANE verification.

    Under draft-02's flat-FQDN model each agent has its own owner name, so DNSSEC
    is checked per agent rather than once for the zone. DNSSEC does NOT apply to
    HTTP-catalog / ARD agents (``endpoint_source`` in ``CATALOG_ENDPOINT_SOURCES``):
    they have no DNS SVCB owner name (their trust is ``catalog_trust``), so they are
    exempt — ``require_dnssec`` never raises for them and their ``dnssec_validated``
    stays at its default. Every other agent (a real ``dns_svcb`` record, or an
    explicit ``direct`` / ``directory`` endpoint) IS checked, fail-safe.

    The per-agent DNSSEC check runs when ``require_dnssec``, ``min_dnssec``,
    ``verify_dane``, or ``verify_signatures`` is set; ``require_dnssec``
    additionally raises when an in-scope agent is unvalidated.

    ``verify_signatures`` belongs in that list because the JWS branch consumes the
    verdict: a DNSSEC-validated record skips JWS, and without the check every agent
    reads as unvalidated. Omitting it made the same record on the same zone through
    the same resolver report ``dnssec_validated=False`` and ``VERIFIED`` on its own,
    but ``True`` and ``SKIPPED_DNSSEC`` once an unrelated flag like ``verify_dane``
    was added. It cost nothing while the field was internal, and became a false
    statement about a zone's posture once discovery started reporting it.

    Query cost: one DNSSEC lookup per agent. This used to be offset by skipping
    the JWKS fetch on a signed zone, but the skip was removed -- an AD flag with
    no chain validation must not suppress cryptography a caller asked for -- so
    the lookup is now a straight addition. The JWKS itself is fetched once per
    zone, single-flighted and cached.

    Returns whether DNSSEC was validated across all in-scope (non-catalog) agents.
    """
    per_agent_dnssec: dict[str, bool] = {}

    dnssec_scope = [a for a in agents if a.endpoint_source not in CATALOG_ENDPOINT_SOURCES]
    if dnssec_scope and _dnssec_check_runs(
        require_dnssec=require_dnssec,
        min_dnssec=min_dnssec,
        verify_dane=verify_dane,
        verify_signatures=verify_signatures,
    ):
        from dns_aid.core.validator import _check_dnssec_with_evidence

        results = await asyncio.gather(
            *[_check_dnssec_with_evidence(a.fqdn) for a in dnssec_scope],
            return_exceptions=True,
        )
        for agent, outcome in zip(dnssec_scope, results, strict=True):
            # Only the AD flag feeds the trust decision. The RRSIG observation
            # is recorded alongside it so an unvalidated result can say whether
            # the zone is signed at all, but it never influences `ok`.
            ok = isinstance(outcome, tuple) and outcome[0] is True
            per_agent_dnssec[agent.fqdn] = ok
            agent.dnssec_validated = ok
            agent.dnssec_signed = outcome[1] if isinstance(outcome, tuple) else None

        if require_dnssec and not all(per_agent_dnssec.values()):
            failed = sorted(f for f, ok in per_agent_dnssec.items() if not ok)
            raise DNSSECError(
                f"DNSSEC validation required but the following agent "
                f"FQDNs were not authenticated (AD flag not set): {failed}"
            )

    if enrich_endpoints and agents:
        try:
            await _enrich_agents_with_endpoint_paths(agents)
        except Exception:
            logger.debug("Endpoint enrichment failed (non-fatal)", exc_info=True)

    if verify_signatures and agents:
        # A DNSSEC-validated record normally skips JWS: the DNS chain already
        # authenticates it and JWS is the fallback for zones that cannot sign.
        # That is an optimisation, never a substitute. When the caller demanded a
        # signature, verify it.
        #
        # Letting the skip satisfy the demand broke it in both directions at once.
        # Too permissive: DNSSEC here is the AD flag with no chain validation, so
        # an attacker who can forge answers for an unsigned zone -- precisely the
        # adversary JWS exists to stop -- sets AD=1, attaches any garbage sig, and
        # require_signed passes with no cryptography performed. Too strict: a skip
        # populates no signature_algorithm, so require_signature_algorithm dropped
        # every agent on a validating resolver while returning them all on a
        # non-validating one.
        # Always verify. verify_signatures means verify signatures.
        #
        # The skip existed because a DNSSEC-validated record is already
        # authenticated, so the JWS is redundant. But DNSSEC here is the AD flag
        # with no chain validation, and an on-path attacker or a hostile resolver
        # sets that bit at will -- which is the exact adversary the JWS fallback
        # exists to stop. Letting it suppress the check meant a forged record
        # reported skipped_dnssec, documented to consumers as "not checked
        # because DNSSEC already authenticated it, the stronger guarantee". A
        # reassuring sentence produced entirely from attacker-controlled input,
        # on a record whose signature would have failed.
        #
        # The JWKS is cached per zone, so the cost is one fetch, not one per agent.
        await _verify_agent_signatures(agents, domain)

    if verify_dane and agents:
        await _verify_agents_dane(agents)

    return bool(per_agent_dnssec) and all(per_agent_dnssec.values())


async def _verify_agents_dane(agents: list[AgentRecord]) -> None:
    """Opt-in DANE: bind each agent's endpoint TLS cert to its DANE/TLSA record.

    Defense-in-depth on the *resolved endpoint* — it does NOT affect the catalog /
    pointer trust decision. Like :func:`dns_aid.core.validator.verify`, DANE without
    a DNSSEC-validated chain carries no integrity guarantee (RFC 6698 §10.1), so a
    positive DANE result is demoted to ``None`` (unknown) unless the agent's DNS
    response was DNSSEC-validated. Result is stamped on ``AgentRecord.dane_verified``.
    """
    from dns_aid.core.validator import _check_dane

    targets = [a for a in agents if a.target_host]
    if not targets:
        return

    # Bounded concurrency, bounded total. This ran strictly sequentially, and each
    # check opens a TLS connection worth up to DANE_CONNECT_TIMEOUT plus teardown,
    # so a zone with twenty agents blocked discovery for minutes. The MCP server
    # caps a tool call at 120s, so a large zone lost every result rather than just
    # its DANE column. The semaphore also keeps a wide zone from opening one socket
    # per agent at once.
    sem = asyncio.Semaphore(MAX_CONCURRENT_DANE)

    async def _one(agent: AgentRecord) -> None:
        # Gate BEFORE dialling. The demotion below discards the result for an
        # unauthenticated record anyway, so opening the connection bought
        # nothing and left an attacker-chosen host:port reachable with strictly
        # less capability than a DANE verdict requires.
        if not agent.dnssec_validated:
            agent.dane_verified = None
            return
        async with sem:
            try:
                dane = await _check_dane(agent.target_host, agent.port, verify_cert=True)
            except Exception:  # noqa: BLE001 — DANE is best-effort defense-in-depth
                logger.debug("DANE verification failed", agent=agent.name, exc_info=True)
                dane = None
            # TWO gates, neither replacing the other. _check_dane requires AD on
            # the TLSA RRset's own owner name (RFC 6698 Section 4.1); this one
            # requires it on the record that named the target.
            #
            # LIMIT, stated plainly because the code cannot enforce it: both are
            # AD-flag-only. validator.py does not build or verify a DNSSEC chain,
            # so both gates rest on trusting the resolver and the path to it. An
            # attacker who can set AD on answers this client sees defeats both at
            # once. What is proven is "the resolver asserted AD on both RRsets",
            # not "both RRsets are authentic". Full chain validation is the fix
            # and is not implemented here. Without it an
            # attacker who can forge the SVCB answer for an unsigned zone points
            # target at a zone they own and legitimately DNSSEC-sign, publishes a
            # real TLSA pinning their own certificate, and collects
            # dane_verified=True: every signature checks out, on a host they
            # chose. RFC 6698 Section 10.1 requires the whole chain to the name
            # dialled, not just the leaf data at the end of it.
            if dane is not None and not agent.dnssec_validated:
                dane = None
            agent.dane_verified = dane

    tasks = [asyncio.create_task(_one(a)) for a in targets]
    try:
        done, pending = await asyncio.wait(tasks, timeout=DANE_TOTAL_BUDGET_SECONDS)
    except BaseException:
        # asyncio.wait propagates cancellation to its caller WITHOUT cancelling
        # the awaitables it was given. Without this, a consumer wrapping
        # discover() in wait_for left every task alive with no one holding a
        # reference: sockets open, AgentRecords the caller already discarded
        # still being mutated, and "Task was destroyed but it is pending" at
        # loop close.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise

    # _one swallows _check_dane failures, but the assignment after it is a
    # Pydantic model write that can raise. Unretrieved, that surfaces later as a
    # GC warning with the agent silently holding a stale value.
    for task in done:
        if task.cancelled():
            continue
        exc = task.exception()
        if exc is not None:
            logger.warning("DANE task failed", error=str(exc))

    if pending:
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        # Unchecked agents keep dane_verified=None, which reads as unknown rather
        # than as a failed binding. Logged rather than dropped silently: a capped
        # run that says nothing is indistinguishable from full coverage.
        logger.warning(
            "DANE budget exhausted; remaining endpoints left unverified",
            checked=len(done),
            unchecked=len(pending),
            budget_seconds=DANE_TOTAL_BUDGET_SECONDS,
        )


def _drop_unverified_off_domain(agents: list[AgentRecord], domain: str) -> list[AgentRecord]:
    """Drop off-domain (JWS-trust) records whose signature did not verify.

    An off-domain catalog is followed only because the caller opted into
    ``verify_signatures``; unlike a DNS-plane record it has NO authoritative-DNS
    trust basis, so its per-record JWS signature is the sole anchor. Records that
    did not verify are dropped regardless of ``require_signed`` — enabling
    ``verify_signatures`` alone must never surface an unverified off-domain
    record. On-domain / DNSSEC / pure-DNS records (``catalog_trust`` in
    {``tls_domain``, ``dnssec``, ``None``}) are unaffected.
    """
    kept = [
        a for a in agents if not (a.catalog_trust == "jws" and a.signature_verified is not True)
    ]
    dropped = len(agents) - len(kept)
    if dropped:
        logger.info("sdk.dropped_unverified_off_domain", domain=domain, dropped=dropped)
    return kept


@scoped_nameservers
async def discover(
    domain: str,
    protocol: str | Protocol | None = None,
    name: str | None = None,
    # draft-02 §6.2 relaxes DNSSEC to MAY by default; MUST applies only when
    # TLSA / DANE is in use (RFC 6698 §10.1). Default False matches the
    # baseline SVCB-only deployment posture. Opt-in True when the consumer
    # wants AD-flag enforcement or when records carry TLSA hints.
    require_dnssec: bool = False,
    use_http_index: bool = False,
    enrich_endpoints: bool = True,
    verify_signatures: bool = False,
    trust_dnssec_pointers: bool = False,
    verify_dane: bool = False,
    *,
    # Path A in-memory filter kwargs (FR-002, FR-021..FR-023). All optional; default
    # behavior is unchanged when none are passed.
    capabilities: list[str] | None = None,
    capabilities_any: list[str] | None = None,
    auth_type: str | None = None,
    intent: str | None = None,
    transport: str | None = None,
    realm: str | None = None,
    min_dnssec: bool = False,
    text_match: str | None = None,
    require_signed: bool = False,
    require_signed_params: bool = False,
    require_signature_algorithm: list[str] | None = None,
    allow_legacy: bool | None = None,
    nameservers: str | Sequence[str] | None = None,
) -> DiscoveryResult:
    """
    Discover AI agents at a domain using DNS-AID protocol.

    Queries DNS for SVCB records under _agents.{domain} and returns discovered agent
    endpoints, optionally filtered by structured kwargs.

    Args:
        domain: Domain to search for agents (e.g., "example.com").
        protocol: Filter by protocol ("a2a", "mcp", or None for all).
        name: Filter by specific agent name (or None for all).
        require_dnssec: Require DNSSEC validation (raises if invalid). Per
            draft-02 §6.2 DNSSEC is MAY by default; consumers SHOULD set this
            to True for TLSA/DANE-bound deployments, where unsigned records
            cannot be trusted (RFC 6698 §10.1). SVCB-only deployments may
            leave this False.
        use_http_index: If True, fetch agent list from HTTP endpoint
            (``/.well-known/agents-index.json``) instead of DNS-only discovery.
        enrich_endpoints: If True (default), fetch ``.well-known/agent-card.json``
            from each discovered agent's host to resolve protocol-specific endpoint paths.
        verify_signatures: If True, verify JWS signatures. Implicit when ``require_signed``
            is set so the trust filter has data to act on. This is also the default
            trust anchor for an *off-domain* ARD catalog pointer: a pointer to a
            different registrable domain is followed when its catalog's records
            JWS-verify against the queried domain's JWKS (resolver-independent).
        trust_dnssec_pointers: Opt-in (default False). When True, an off-domain ARD
            catalog pointer (``_catalog._agents`` / ``_index._agents`` whose target
            is a different registrable domain) is also followed when the pointer
            record is DNSSEC-validated. Off by default because the AD flag is only
            trustworthy with a validating resolver over a secure path (localhost /
            DoT / DoH) and following it redirects discovery to a foreign host —
            enable only when you run such a resolver. On-domain pointers and JWS do
            not require this.
        verify_dane: Opt-in (default False). When True, each resolved agent's endpoint
            TLS certificate is checked against its DANE/TLSA record — defense-in-depth on
            the endpoint that does NOT change the catalog/pointer trust decision. A
            positive result is demoted to unknown unless the agent's DNS response was
            DNSSEC-validated (DANE without DNSSEC carries no integrity guarantee), so pair
            it with ``require_dnssec`` / ``min_dnssec`` for a meaningful result. Surfaced
            on ``AgentRecord.dane_verified``.
        capabilities: All-of capability match. Empty list explicitly matches no records.
        capabilities_any: Any-of capability match. Empty list explicitly matches no records.
        auth_type: Case-insensitive exact match against ``agent.auth_type``.
        intent: Match against ``agent.category``; substring fallback against capabilities.
        transport: For Path A this matches ``agent.protocol.value`` (DNS substrate does not
            surface the wire transport binding; use Path B for streamable-http / sse / etc.).
        realm: Exact match against ``agent.realm``.
        min_dnssec: When True, only records with DNSSEC-validated DNS responses pass.
        text_match: Case-insensitive substring across description, use_cases, capabilities.
        require_signed: Only records whose JWS signature verified pass. Auto-enables
            ``verify_signatures``.
        require_signature_algorithm: Restrict ``require_signed`` to records whose verified
            algorithm appears in this allow-list. Requires ``require_signed=True``.
        nameservers: Recursive resolver(s) for every DNS lookup this call makes,
            instead of the system resolver (``/etc/resolv.conf``). An IP address,
            ``IP#port``, an ``https://`` DoH URL, or a list of them. The DNSSEC
            verdicts reported are that resolver's AD bit, so point this at a
            validating resolver you trust. See :mod:`dns_aid.core.resolver`.

    Returns:
        DiscoveryResult with the post-filter list of agents. An owner that
        publishes several agent protocols (one SVCB record each, draft-02
        §3.1.1) yields one AgentRecord per protocol in the zone-wide and
        name-only paths. With both ``name`` and ``protocol`` set, only the
        record for ``protocol`` is returned; if the owner has none, no agent.

    Raises:
        ValueError: ``text_match`` is the empty string,
            ``require_signature_algorithm`` is set without ``require_signed=True``,
            or ``nameservers`` cannot be parsed.
        DNSSECError: ``require_dnssec=True`` and the response was not authenticated.

    Example:
        >>> result = await discover(
        ...     "example.com",
        ...     protocol="mcp",
        ...     capabilities=["payment-processing"],
        ...     auth_type="oauth2",
        ...     require_signed=True,
        ... )
        >>> for agent in result.agents:
        ...     print(f"{agent.name}: {agent.endpoint_url}")
    """
    if require_signed and not verify_signatures:
        # Implicit upgrade: trust filter needs verification to have run (FR-023).
        verify_signatures = True
        logger.debug("sdk.discover_implicit_verify_signatures", reason="require_signed=True")

    start_time = time.perf_counter()

    protocol = _normalize_protocol(protocol)

    # Build query based on filters. draft-02: the primary owner is a
    # flat FQDN ({name}.{domain}); protocol is no longer in the
    # FQDN — it lives in the bap/alpn SvcParam after resolution. The
    # organization-level index keeps the underscored shape
    # (_index._agents.{domain}) per draft-02 §Known Organization.
    if name and protocol:
        # Known-agent query: flat draft-02 form. Legacy -01 form is
        # tried as a fallback in _query_single_agent when
        # allow_legacy=True (or DNS_AID_LEGACY_01_FALLBACK=1 for
        # callers using the env-flag form). Results that came from the
        # legacy path are stamped legacy_resolved=True on the returned
        # AgentRecord.
        query = f"{name}.{domain}"
    elif protocol:
        query = f"_index._{protocol.value}._agents.{domain}"
    else:
        query = f"_index._agents.{domain}"

    if use_http_index:
        query = f"https://_index._aiagents.{domain}/index-wellknown"

    logger.info(
        "Discovering agents via DNS",
        domain=domain,
        protocol=protocol.value if protocol else None,
        name=name,
        query=query,
        use_http_index=use_http_index,
    )

    agents = await _execute_discovery(
        domain,
        protocol,
        name,
        use_http_index,
        query,
        allow_legacy=allow_legacy,
        verify_signatures=verify_signatures,
        trust_dnssec_pointers=trust_dnssec_pointers,
    )

    # Path A name filter — applied here, *before* enrichment, so we don't fetch
    # cap docs / agent cards / JWKS for agents we're about to discard.
    # ``_execute_discovery`` already short-circuits to a single SVCB query when
    # both ``name`` and ``protocol`` are set; this branch covers the remaining
    # case (name without protocol) where the substrate did a full-zone walk.
    # Comparison is case-insensitive: DNS labels are case-insensitive per
    # RFC 1035, so ``--name Test`` should match a record published as ``test``.
    if name and not (use_http_index or protocol):
        needle = name.lower()
        agents = [a for a in agents if a.name.lower() == needle]

    dnssec_validated = await _apply_post_discovery(
        agents,
        require_dnssec,
        enrich_endpoints,
        verify_signatures,
        domain,
        min_dnssec=min_dnssec,
        verify_dane=verify_dane,
    )
    # Per-agent `dnssec_validated` is set inside _apply_post_discovery for DNS-plane
    # agents when require_dnssec / min_dnssec / verify_dane is set; no re-stamp here.

    # Off-domain catalogs (catalog_trust=="jws") have their JWS signature as the
    # sole trust anchor — drop any that did not verify even when require_signed
    # is off, so verify_signatures alone can't surface an unverified off-domain
    # record.
    # Reduced coverage is reported loudly even when not filtered on. Every record
    # published before the svcb claim binds only the endpoint tuple, so its
    # capability pointer can be swapped while the signature still verifies.
    # require_signed_params refuses those, but it defaults off so that existing
    # records keep matching -- which means without this warning the exposure is
    # silent for exactly the population that has it.
    unattested = [
        a.fqdn
        for a in agents
        if a.signature_verified is True and a.signature_covers_params is not True
    ]
    if unattested:
        logger.warning(
            "signature verified but does not cover the record parameters; "
            "the capability pointer on these records is not attested. "
            "Ask the publisher to re-sign, or set require_signed_params=True to refuse them",
            count=len(unattested),
            fqdns=unattested[:10],
        )

    agents = _drop_unverified_off_domain(agents, domain)

    # Apply Path A in-memory filters (FR-002, FR-021..FR-023). When no filter kwargs are
    # set, ``apply_filters`` short-circuits and returns the input list unchanged.
    pre_filter_count = len(agents)
    agents = apply_filters(
        agents,
        capabilities=capabilities,
        capabilities_any=capabilities_any,
        auth_type=auth_type,
        intent=intent,
        transport=transport,
        realm=realm,
        min_dnssec=min_dnssec,
        text_match=text_match,
        require_signed=require_signed,
        require_signed_params=require_signed_params,
        require_signature_algorithm=require_signature_algorithm,
    )
    if len(agents) != pre_filter_count:
        active_filters = [
            n
            for n, v in (
                ("capabilities", capabilities),
                ("capabilities_any", capabilities_any),
                ("auth_type", auth_type),
                ("intent", intent),
                ("transport", transport),
                ("realm", realm),
                ("min_dnssec", min_dnssec),
                ("text_match", text_match),
                ("require_signed", require_signed),
                ("require_signature_algorithm", require_signature_algorithm),
            )
            if v
        ]
        logger.debug(
            "sdk.discover_filtered",
            domain=domain,
            pre_filter_count=pre_filter_count,
            post_filter_count=len(agents),
            filters_applied=active_filters,
        )

    elapsed_ms = (time.perf_counter() - start_time) * 1000

    _stamp_discovered_at(agents)

    result = DiscoveryResult(
        query=query,
        domain=domain,
        agents=agents,
        dnssec_validated=dnssec_validated,
        cached=False,
        query_time_ms=elapsed_ms,
    )

    logger.info(
        "Discovery complete",
        domain=domain,
        agents_found=result.count,
        time_ms=f"{elapsed_ms:.2f}",
        use_http_index=use_http_index,
    )

    return result


def _rrset_owner(answers: object, queried: str) -> str:
    """Owner name of the RRset in ``answers``, without the trailing dot.

    RFC 9460 §2.5.2: a ServiceMode TargetName of "." means the owner of the
    record, which after a CNAME is the CNAME's target, not the queried name.
    dnspython reports it as ``Answer.canonical_name``; anything else (no
    answer object, tests passing plain lists) falls back to ``queried``.
    """
    canonical = getattr(answers, "canonical_name", None)
    if not isinstance(canonical, dns.name.Name):
        return queried.rstrip(".")
    return str(canonical).rstrip(".") or queried.rstrip(".")


@dataclass
class _DNSProtocolEvidence:
    """Protocol evidence from the same DNS lookup that built one agent record."""

    protocol_mismatch: bool = False
    explicit_protocol: Protocol | None = None


async def _query_single_agent(
    domain: str,
    name: str,
    protocol: Protocol,
    *,
    allow_legacy: bool | None = None,
    strict_protocol: bool = False,
    protocol_evidence: _DNSProtocolEvidence | None = None,
) -> AgentRecord | None:
    """Query DNS for one agent record at ``{name}.{domain}``.

    An owner can carry one ServiceMode SVCB record per agent protocol
    (draft-02 §3.1.1). The record returned is the one whose protocol
    (bap, else alpn) matches ``protocol``, else one that names no protocol
    we model. The choice does not depend on the order the resolver returns
    the RRset in. When nothing matches, ``strict_protocol=True`` returns
    ``None`` (the caller asked for ``protocol``); otherwise ``protocol`` is
    only a placeholder probe and the lowest-SvcPriority record is returned
    with its own protocol (RFC 9460 §2.4.1). Use :func:`_query_owner_agents`
    to get every protocol at the owner.

    See :func:`_query_owner_agents` for the legacy -01 fallback.
    ``protocol_evidence`` receives the selected record's explicit protocol
    and distinguishes a strict mismatch from an absent DNS answer.
    """
    records = await _query_owner_agents(
        domain,
        name,
        protocol,
        allow_legacy=allow_legacy,
        all_protocols=False,
        strict_protocol=strict_protocol,
        protocol_evidence=protocol_evidence,
    )
    return records[0] if records else None


async def _query_owner_agents(
    domain: str,
    name: str,
    protocol: Protocol,
    *,
    allow_legacy: bool | None = None,
    all_protocols: bool = True,
    strict_protocol: bool = False,
    protocol_evidence: _DNSProtocolEvidence | None = None,
) -> list[AgentRecord]:
    """Query DNS for the agent records at ``{name}.{domain}``.

    Returns one AgentRecord per agent protocol published at the owner,
    ordered by SvcPriority (``all_protocols=True``), or only the record
    :func:`_query_single_agent` would pick (``all_protocols=False``).
    ``protocol`` is the probe: it shapes the legacy -01 name and labels a
    record that carries no recognised bap/alpn.

    draft-02: tries the flat FQDN ({name}.{domain}) first. If that
    returns no answer AND the caller permits legacy fallback, also tries
    the legacy -01 shape (_{name}._{protocol}._agents.{domain}) so
    consumers can still resolve publishers that haven't migrated.

    Legacy fallback is opt-in per call:

    - ``allow_legacy=True`` — fallback enabled for this call.
    - ``allow_legacy=False`` — fallback disabled regardless of env.
    - ``allow_legacy=None`` (default) — defer to the env flag
      ``DNS_AID_LEGACY_01_FALLBACK`` for backwards compatibility with
      existing deployments.

    When the legacy path serves an answer, the returned ``AgentRecord``
    has ``legacy_resolved=True`` and a warning is logged so operators
    can detect publishers that haven't migrated and downstream filters
    can down-weight legacy records.
    """
    fqdn = f"{name}.{domain}"
    legacy_fqdn: str | None = None
    if allow_legacy is True or (
        allow_legacy is None
        and os.environ.get("DNS_AID_LEGACY_01_FALLBACK", "").lower() in ("1", "true", "yes")
    ):
        legacy_fqdn = f"_{name}._{protocol.value}._agents.{domain}"
    resolved_via_legacy = False

    try:
        resolver = make_resolver()

        # Query SVCB record. dnspython uses type 64 for SVCB.
        # draft-02: try the flat FQDN first. On NoAnswer / NXDOMAIN
        # try the legacy -01 shape if the back-compat env flag is set.
        async def _try(name_to_query: str) -> dns.resolver.Answer:
            try:
                return await resolver.resolve(name_to_query, "SVCB")
            except dns.resolver.NoAnswer:
                # HTTPS record (type 65) is the protocol-specific alias
                # of SVCB; some publishers may have used it instead.
                return await resolver.resolve(name_to_query, "HTTPS")

        try:
            answers = await _try(fqdn)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            answers = None
            if legacy_fqdn is not None:
                try:
                    logger.warning(
                        "Flat FQDN returned no answer; serving legacy -01 fallback",
                        fqdn=fqdn,
                        legacy_fqdn=legacy_fqdn,
                        note="caller will receive legacy_resolved=True on this record",
                    )
                    answers = await _try(legacy_fqdn)
                    # Hand the legacy FQDN downstream so logging is accurate.
                    fqdn = legacy_fqdn
                    resolved_via_legacy = True
                except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                    answers = None
            if answers is None:
                # Last-resort tier: TXT-encoded fallback for DNS providers that
                # can't serve SVCB. Only once every SVCB owner is dry, flat
                # then legacy -01: a TXT record never overrides an SVCB record,
                # so someone who can only write TXT at the flat name cannot
                # shadow an agent whose real SVCB lives at the legacy name.
                txt_agent = await _try_txt_fallback(
                    resolver, fqdn, name, domain, protocol, strict_protocol=strict_protocol
                )
                if txt_agent is None and legacy_fqdn is not None:
                    txt_agent = await _try_txt_fallback(
                        resolver,
                        legacy_fqdn,
                        name,
                        domain,
                        protocol,
                        legacy_resolved=True,
                        strict_protocol=strict_protocol,
                    )
                return [txt_agent] if txt_agent is not None else []

        service_rdatas = await _service_mode_rdatas(resolver, answers, fqdn)
        # RFC 9460 §8: a client MUST ignore an RR whose ``mandatory`` list
        # names a key it does not implement. This is how a publisher fails
        # closed, e.g. making ``cap-sha256`` mandatory so a client that would
        # not check the pin skips the record instead of using it unpinned.
        # Filter before selection: only that RR is dropped, and protocol /
        # priority selection never picks a record we would then discard.
        service_rdatas = [
            (owner, rdata)
            for owner, rdata in service_rdatas
            if not _skip_for_unsupported_mandatory(rdata, fqdn)
        ]
        if not service_rdatas:
            return []

        selected = _select_service_rdatas(
            service_rdatas,
            protocol,
            all_protocols=all_protocols,
            strict_protocol=strict_protocol,
        )
        if protocol_evidence is not None:
            protocol_evidence.protocol_mismatch = not selected
        records: list[AgentRecord] = []
        for owner, rdata in selected:
            record = await _agent_record_from_rdata(
                rdata,
                owner=owner,
                domain=domain,
                name=name,
                fqdn=fqdn,
                probe=protocol,
                resolved_via_legacy=resolved_via_legacy,
            )
            if record is not None:
                records.append(record)
                if protocol_evidence is not None and not all_protocols:
                    protocol_evidence.explicit_protocol = _rdata_protocol(rdata)
        return records
    except Exception as e:
        logger.debug("Failed to query agent", fqdn=fqdn, error=str(e))

    return []


async def _service_mode_rdatas(resolver: Any, answers: Any, fqdn: str) -> list[tuple[str, Any]]:
    """``(owner, rdata)`` for the ServiceMode records an owner resolves to.

    RFC 9460 §2.4.2: if the RRset holds an AliasMode record (priority 0),
    the ServiceMode records beside it are ignored and the alias target's
    ServiceMode records are used instead. An AliasMode TargetName of "."
    means the service is unavailable (§2.5.1), so nothing is returned.

    ``owner`` is the name each record was found at, which a ServiceMode
    TargetName of "." refers to (§2.5.2): the answer's canonical name, so
    the CNAME target when the query followed one, or the alias target's.
    """
    aliases = [r for r in answers if r.priority == 0]
    if not aliases:
        owner = _rrset_owner(answers, fqdn)
        return [(owner, r) for r in answers]

    # One AliasMode record per RRset (§2.4.2); with several, use the first.
    alias_target = str(aliases[0].target).rstrip(".")
    if not alias_target:
        return []
    logger.debug("Following SVCB AliasMode", fqdn=fqdn, alias_target=alias_target)
    try:
        alias_answers = await resolver.resolve(alias_target, "SVCB")
    except Exception:
        logger.debug("AliasMode resolution failed", alias=alias_target)
        return []
    owner = _rrset_owner(alias_answers, alias_target)
    return [(owner, r) for r in alias_answers if r.priority > 0]


def _rdata_protocol(rdata: Any) -> Protocol | None:
    """The agent protocol one SVCB rdata names (bap, then alpn), or ``None``."""
    from dns_aid.core.bap import normalize_bap

    alpn_values: list[str] = []
    params = getattr(rdata, "params", None) or {}
    alpn_param = params.get(1) if hasattr(params, "get") else None
    for _id in getattr(alpn_param, "ids", None) or []:
        with contextlib.suppress(Exception):
            alpn_values.append(_id.decode() if isinstance(_id, (bytes, bytearray)) else str(_id))
    bap = normalize_bap(_parse_svcb_custom_params(str(rdata)).get("bap"))
    return _explicit_protocol(bap, alpn_values)


def _select_service_rdatas(
    rdatas: list[tuple[str, Any]],
    protocol: Protocol,
    *,
    all_protocols: bool,
    strict_protocol: bool = False,
) -> list[tuple[str, Any]]:
    """Choose which ``(owner, rdata)`` pairs at one owner become AgentRecords.

    Candidates are taken in SvcPriority order (RFC 9460 §2.4.1; the sort is
    stable, so equal priorities keep answer order). A record that names no
    protocol we model (e.g. ``alpn="h2"`` with no bap) is labelled with the
    probe ``protocol`` downstream, so it only stands in for ``protocol``
    when no record names ``protocol`` itself.

    - ``all_protocols=True``: the lowest-priority record per protocol.
    - ``all_protocols=False``: the lowest-priority record for ``protocol``,
      else an unnamed one. When the owner publishes neither, nothing with
      ``strict_protocol=True``, otherwise the lowest-priority record overall
      (the caller then sees that record's own protocol).
    """
    ordered = sorted(rdatas, key=lambda pair: pair[1].priority)
    named = [(pair, _rdata_protocol(pair[1])) for pair in ordered]
    unnamed = [pair for pair, p in named if p is None]

    if not all_protocols:
        for pair, proto in named:
            if proto == protocol:
                return [pair]
        if unnamed:
            return unnamed[:1]
        return [] if strict_protocol else ordered[:1]

    seen: set[Protocol] = set()
    picked: list[tuple[str, Any]] = []
    for pair, proto in named:
        if proto is not None and proto not in seen:
            seen.add(proto)
            picked.append(pair)
    if unnamed and protocol not in seen:
        picked.append(unnamed[0])
    return sorted(picked, key=lambda pair: pair[1].priority)


async def _agent_record_from_rdata(
    rdata: Any,
    *,
    owner: str,
    domain: str,
    name: str,
    fqdn: str,
    probe: Protocol,
    resolved_via_legacy: bool,
) -> AgentRecord | None:
    """Build an AgentRecord from one ServiceMode SVCB rdata at ``fqdn``.

    Fetches the capability descriptor named by the record (``cap`` /
    ``well-known``) and falls back to the owner's TXT. Returns ``None`` when
    the record must be refused (cap-sha256 mismatch).
    """
    # Parse ServiceMode SVCB record
    target = str(rdata.target).rstrip(".")
    if not target:
        # RFC 9460 §2.5.2: in ServiceMode a TargetName of "." means the
        # owner name itself (see _service_mode_rdatas for which owner).
        target = owner

    # Extract standard parameters
    port = 443
    ipv4_hint = None
    ipv6_hint = None
    alpn_values: list[str] = []

    if hasattr(rdata, "params") and rdata.params:
        # alpn (SvcParamKey 1) — draft-02 carries the agent protocol
        # here when `bap` is absent (the default publish shape). A
        # record may advertise several alpn ids, so collect them all
        # and let _reconcile_protocol pick the one we model. Decode
        # defensively: a single malformed id must not drop the record.
        alpn_param = rdata.params.get(1)
        if alpn_param is not None:
            for _id in getattr(alpn_param, "ids", None) or []:
                with contextlib.suppress(Exception):
                    alpn_values.append(
                        _id.decode() if isinstance(_id, (bytes, bytearray)) else str(_id)
                    )
        # Port (SvcParamKey 3)
        port_param = rdata.params.get(3)
        if port_param and hasattr(port_param, "port"):
            port = port_param.port
        # ipv4hint (SvcParamKey 4) — per IETF draft Section 4.4.2,
        # SHOULD be used to reduce follow-up A/AAAA queries
        ipv4_param = rdata.params.get(4)
        if ipv4_param:
            addrs = getattr(ipv4_param, "addresses", None)
            if addrs:
                ipv4_hint = str(addrs[0])
        # ipv6hint (SvcParamKey 6)
        ipv6_param = rdata.params.get(6)
        if ipv6_param:
            addrs = getattr(ipv6_param, "addresses", None)
            if addrs:
                ipv6_hint = str(addrs[0])
    elif hasattr(rdata, "port") and rdata.port:
        port = rdata.port

    # Extract DNS-AID custom params from SVCB presentation format.
    # dnspython stores params as a dict keyed by SvcParamKey integers.
    # Custom/private-use params may appear as string keys in the
    # presentation format. We parse the text representation to extract them.
    svcb_text = str(rdata)
    custom_params = _parse_svcb_custom_params(svcb_text)

    cap_uri = custom_params.get("cap")
    cap_sha256 = custom_params.get("cap-sha256")
    well_known_path = _well_known_from_rdata(rdata, fqdn, custom_params.get("well-known"))
    # draft-02 §5.1 (Bulk Agent Protocol, experimental): `bap`
    # carries a single agent-protocol identifier per record in
    # either bare (``mcp``) or versioned (``mcp=1.0``) form.
    # Pre-draft-02 records may have a comma-separated list; the
    # shared ``normalize_bap`` helper collapses that to the
    # first non-empty token and warns so the data loss is
    # observable. Use the same helper in the SDK and indexer
    # so all consumers agree on the collapse semantics.
    from dns_aid.core.bap import normalize_bap

    bap = normalize_bap(custom_params.get("bap"))

    # draft-02: the protocol lives in the SVCB record, not the FQDN.
    # Stamp the record's true protocol (bap, then alpn) over the query
    # probe so by-FQDN, zone-walk, and HTTP-index discovery all label
    # the agent correctly — otherwise a default-published a2a/https
    # agent (alpn, no bap) is mislabeled with the mcp probe and fails
    # the JWS binding check (payload.alpn == agent.protocol.value).
    protocol = _reconcile_protocol(probe, bap, alpn_values)

    policy_uri = custom_params.get("policy")
    realm = custom_params.get("realm")
    connect_class = custom_params.get("connect-class")
    connect_meta = custom_params.get("connect-meta")
    enroll_uri = custom_params.get("enroll-uri")
    # The JWS record signature (`sig`, key65405). Parsing is
    # unconditional and independent of DNSSEC: the value is carried on
    # the record whether or not it will later be verified. Verification
    # itself runs for every agent carrying a sig -- see
    # _verify_agent_signatures for why a DNSSEC-validated record does
    # not suppress it.
    # Every name in DNS_AID_KEY_MAP must be extracted here; the
    # completeness test in tests/unit/core/test_svcb_param_coverage.py
    # fails if a key is added to the map without being wired up.
    sig = custom_params.get("sig")

    # Capability tiers (descriptor fetch, agent card, TXT); shared
    # with the TXT fallback path. None means refuse (digest mismatch).
    descriptor = await _resolve_descriptor(fqdn, target, cap_uri, cap_sha256, well_known_path)
    if descriptor is None:
        return None
    capabilities = descriptor.capabilities
    capability_source = descriptor.capability_source
    agent_card = descriptor.agent_card
    cap_sha256_applied = descriptor.cap_sha256_applied
    cap_metadata = descriptor.cap_metadata

    return AgentRecord(
        name=name,
        domain=domain,
        protocol=protocol,
        target_host=target,
        port=port,
        ipv4_hint=ipv4_hint,
        ipv6_hint=ipv6_hint,
        capabilities=capabilities,
        legacy_resolved=resolved_via_legacy,
        cap_uri=cap_uri,
        cap_sha256=cap_sha256,
        cap_sha256_verified=cap_sha256_applied,
        cap_metadata=cap_metadata,
        well_known_path=well_known_path,
        bap=bap,
        policy_uri=policy_uri,
        realm=realm,
        connect_class=connect_class,
        connect_meta=connect_meta,
        enroll_uri=enroll_uri,
        sig=sig,
        capability_source=capability_source,
        endpoint_source="dns_svcb",  # Endpoint resolved via DNS SVCB lookup
        agent_card=agent_card,
    )


# Derive the recognised DNS-AID SvcParamKey name set from the
# single source of truth in models.py so adding a new key in one
# place (DNS_AID_KEY_MAP) automatically updates the parser. Earlier
# this was a literal set hand-maintained here, so adding a key meant
# editing three different files.
from dns_aid.core.models import DNS_AID_KEY_MAP, DNS_AID_KEY_MAP_REVERSE  # noqa: E402

_DNS_AID_KEY_NAMES: frozenset[str] = frozenset(DNS_AID_KEY_MAP.keys())


def _well_known_from_rdata(rdata: Any, fqdn: str, text_value: str | None) -> str | None:
    """The record's ``well-known`` suffix, decoded from the raw SvcParam bytes.

    Handles both the plain string DNS-AID publishes and the
    draft-mk-dnsop-svcb-well-known-01 length-prefixed list (#317); with
    several suffixes the first one that validates is used. The text
    rendering is only a fallback for rdata without raw params. An
    undecodable or invalid value is logged and treated as absent: the
    record is kept, its descriptor just isn't fetched.
    """
    from dns_aid.core.well_known import WellKnownDecodeError, read_well_known
    from dns_aid.utils.validation import ValidationError, validate_well_known_path

    try:
        suffixes = read_well_known(rdata)
    except WellKnownDecodeError as exc:
        logger.warning(
            "well-known SvcParamKey undecodable — skipping descriptor fetch",
            fqdn=fqdn,
            reason=str(exc),
        )
        return None
    if suffixes is None:
        suffixes = [text_value] if text_value else []
    for suffix in suffixes:
        try:
            validate_well_known_path(suffix)
        except ValidationError:
            continue
        return suffix
    if suffixes:
        # Keep the record, skip only the descriptor fetch. Passing the invalid
        # value on made AgentRecord validation reject it, which dropped the
        # whole agent with nothing above debug level.
        logger.warning(
            "well-known SvcParamKey rejected — skipping descriptor fetch",
            fqdn=fqdn,
            well_known=suffixes,
        )
    return None


# SvcParamKeys this client implements, for the RFC 9460 §8 mandatory check.
# ech (5) and dohpath (7) are parsed by dnspython but not acted on, so a record
# that makes them mandatory is skipped, as the RFC requires.
_RFC9460_KEY_NAMES: dict[str, str] = {
    "key0": "mandatory",
    "key1": "alpn",
    "key2": "no-default-alpn",
    "key3": "port",
    "key4": "ipv4hint",
    "key5": "ech",
    "key6": "ipv6hint",
    "key7": "dohpath",
}
_SUPPORTED_MANDATORY_KEYS: frozenset[str] = (
    frozenset(_RFC9460_KEY_NAMES.values()) - {"ech", "dohpath"}
) | frozenset(DNS_AID_KEY_MAP)


def _unsupported_mandatory_keys(svcb_text: str) -> list[str]:
    """Keys in the record's ``mandatory`` list that this client does not implement.

    Keys are compared by name; ``keyNNNNN`` forms are mapped to names first
    (RFC 9460 keys and the DNS-AID keys in ``DNS_AID_KEY_MAP``).
    """
    try:
        parts = shlex.split(svcb_text)
    except ValueError:
        return []
    for part in parts:
        key, sep, value = part.partition("=")
        if not sep or key.strip().lower() != "mandatory":
            continue
        listed = [k.strip().lower() for k in value.split(",") if k.strip()]
        names = [_RFC9460_KEY_NAMES.get(k, DNS_AID_KEY_MAP_REVERSE.get(k, k)) for k in listed]
        return [k for k in names if k not in _SUPPORTED_MANDATORY_KEYS]
    return []


def _skip_for_unsupported_mandatory(rdata: Any, fqdn: str) -> bool:
    """True (and logged) when ``rdata`` makes a key mandatory that we don't implement."""
    unsupported = _unsupported_mandatory_keys(str(rdata))
    if unsupported:
        logger.warning(
            "Skipping SVCB record with unsupported mandatory keys",
            fqdn=fqdn,
            unsupported_keys=unsupported,
        )
    return bool(unsupported)


def _parse_svcb_custom_params(svcb_text: str) -> dict[str, str]:
    """Parse DNS-AID custom params from an SVCB record's text rendering.

    Accepts both human-readable string names and RFC 9460 keyNNNNN form:

    - String form: ``cap="https://..." bap="mcp=1.0" realm="demo"``
    - Numeric form: ``key65400="https://..." key65402="mcp=1.0"``

    The recognised name set is derived from
    ``dns_aid.core.models.DNS_AID_KEY_MAP`` at module load so this
    stays in lock-step with publishing.
    """
    custom_params: dict[str, str] = {}

    try:
        parts = shlex.split(svcb_text)
    except ValueError:
        return custom_params

    for part in parts:
        if "=" not in part:
            continue
        key, _, value = part.partition("=")
        key = key.strip().lower()

        # Normalize keyNNNNN to string name
        if key in DNS_AID_KEY_MAP_REVERSE:
            key = DNS_AID_KEY_MAP_REVERSE[key]

        if key in _DNS_AID_KEY_NAMES:
            custom_params[key] = value

    return custom_params


@dataclass
class _Descriptor:
    """What the capability-document tiers resolved for one record."""

    capabilities: list[str]
    capability_source: CapabilitySource
    agent_card: A2AAgentCard | None
    cap_sha256_applied: bool
    cap_metadata: dict[str, Any]


async def _resolve_descriptor(
    fqdn: str,
    target: str,
    cap_uri: str | None,
    cap_sha256: str | None,
    well_known_path: str | None,
) -> _Descriptor | None:
    """Run the capability tiers (descriptor fetch, agent card, TXT) for a record.

    Shared by the SVCB path and the TXT fallback so both apply the same
    safeguards: the per-agent fetch budget, the ``cap-sha256`` pin (a
    mismatch refuses the record), the well-known fallback, ``cap_metadata``
    and the dangling-pin warning. Returns None when the record must be
    refused (digest mismatch).
    """
    # Descriptor-fetch precedence (local dns-aid-core convention,
    # NOT spec-mandated — draft §6.1 names only well-known as the
    # source). When both `cap` and `well-known` are present we
    # prefer the explicit locator if it's https-fetchable; if it
    # isn't (URN, JSON-Ref, non-https scheme), we fall back to
    # the reconstructed well-known URL rather than treating the
    # non-fetchable `cap` as terminal.
    capabilities: list[str] = []
    capability_source: CapabilitySource = "none"
    agent_card = None
    cap_sha256_applied = False
    # Operator-defined cap-document fields (issue #174): opaque,
    # unverified passthrough of every key beyond the known schema.
    # Populated whenever a capability document is fetched, even if
    # it contributed no `capabilities` — the extension surface and
    # the capabilities list are independent.
    cap_metadata: dict[str, Any] = {}

    effective_descriptor_url: str | None = None
    descriptor_source_label: Literal["cap_uri", "well_known", "none"] = "none"

    # Item 3: only treat `cap` as a descriptor when it's
    # https-fetchable. The fetcher's SSRF guard would reject
    # other schemes anyway, but routing the decision here lets
    # well-known still get a chance.
    cap_is_https = cap_uri is not None and cap_uri.lower().startswith("https://")
    if cap_is_https:
        effective_descriptor_url = cap_uri
        descriptor_source_label = "cap_uri"

    # Item 4 + path validation: well-known accepts a bare RFC
    # 8615 suffix (e.g. ``agent-card.json``) or an absolute
    # origin path (e.g. ``/.well-known/agent-card.json``,
    # ``/not-well-known/other-card.json``, per draft Figure 3).
    # The validator constrains the character class on both
    # shapes so a forged SVCB can't steer the fetch off origin.
    if effective_descriptor_url is None and well_known_path:
        from dns_aid.utils.validation import (
            ValidationError,
            validate_well_known_path,
        )

        try:
            safe_wk = validate_well_known_path(well_known_path)
        except ValidationError as exc:
            logger.warning(
                "well-known SvcParamKey rejected — skipping descriptor fetch",
                fqdn=fqdn,
                well_known_path=well_known_path,
                reason=str(exc),
            )
            safe_wk = None

        if safe_wk:
            # SVCB target is the host serving the well-known
            # path. Strip any trailing dot for URL construction.
            wk_host = target.rstrip(".")
            if safe_wk.startswith("/"):
                # Absolute origin path — use as-is. Draft Figure
                # 3 includes values outside ``/.well-known/`` so
                # we don't force a prefix here.
                effective_descriptor_url = f"https://{wk_host}{safe_wk}"
            else:
                effective_descriptor_url = f"https://{wk_host}/.well-known/{safe_wk}"
            descriptor_source_label = "well_known"

    # Non-https `cap` (URN, JSON-Ref, etc.) with no fetchable
    # well-known is a metadata-only locator: keep it on the
    # record but don't try to fetch it.
    if effective_descriptor_url is None and cap_uri is not None and not cap_is_https:
        logger.debug(
            "cap is non-https locator and no well-known fallback — "
            "keeping cap on record but skipping descriptor fetch",
            fqdn=fqdn,
            cap_uri=cap_uri,
        )

    if effective_descriptor_url:
        # Per-agent total-time budget on descriptor fetch.
        # fetch_cap_document already times out individual HTTP
        # operations, but a chain of redirects + DNS + TLS can
        # still pile up; cap the whole fetch so one slow agent
        # can't stall a bulk-discovery loop.
        from dns_aid.core.cap_fetcher import CapDigestMismatchError

        cap_doc = None
        descriptor_reachable = True
        try:
            cap_doc = await asyncio.wait_for(
                fetch_cap_document(effective_descriptor_url, expected_sha256=cap_sha256),
                timeout=_DESCRIPTOR_FETCH_BUDGET_SECONDS,
            )
        except TimeoutError:
            descriptor_reachable = False
            logger.warning(
                "Descriptor fetch exceeded per-agent budget — "
                "recording capability_source=descriptor_unreachable",
                fqdn=fqdn,
                descriptor_url=effective_descriptor_url,
                budget_seconds=_DESCRIPTOR_FETCH_BUDGET_SECONDS,
            )
        except CapDigestMismatchError as exc:
            # Per draft §6.1: digest mismatch MUST cause us to
            # refuse the record. Don't fall back to TXT — the
            # operator pinned a specific document and the host
            # served something different. Drop the record so
            # callers don't see an integrity-pinned-looking
            # AgentRecord whose capabilities came from elsewhere.
            logger.warning(
                "cap-sha256 digest mismatch — refusing record",
                fqdn=fqdn,
                descriptor_url=effective_descriptor_url,
                expected=exc.expected,
                actual=exc.actual,
            )
            return None

        # Reachability signal: the operator declared a descriptor
        # locator (cap or well-known) but we couldn't pull bytes
        # off the wire. Distinct from "no descriptor declared",
        # so consumers can tell transient outages from
        # mis-configurations.
        if cap_doc is None and descriptor_reachable:
            descriptor_reachable = False
            logger.debug(
                "Descriptor fetch returned no document",
                fqdn=fqdn,
                descriptor_url=effective_descriptor_url,
            )

        # Surface operator-defined cap-document fields regardless of
        # whether the document also carried `capabilities` — trust is
        # the caller's judgment via cap_sha256_verified (issue #174).
        if cap_doc and cap_doc.metadata:
            cap_metadata = cap_doc.metadata

        # Sanitize before deciding: an all-invalid list must not claim the
        # source and skip the TXT tier, leaving capabilities=[] (#344 review).
        doc_caps = (
            sanitize_discovered_capabilities(
                cap_doc.capabilities, fqdn=fqdn, source=descriptor_source_label
            )
            if cap_doc
            else []
        )
        if doc_caps:
            capabilities = doc_caps
            capability_source = descriptor_source_label
            # If cap_sha256 was supplied AND the fetcher accepted
            # the bytes (it did not raise CapDigestMismatchError),
            # the integrity pin was actually applied to these
            # bytes. Record that as a separate boolean so
            # downstream consumers don't have to guess from the
            # mere presence of cap_sha256.
            if cap_sha256 is not None:
                cap_sha256_applied = True
            logger.debug(
                "Capabilities fetched from descriptor URL",
                fqdn=fqdn,
                descriptor_url=effective_descriptor_url,
                source=descriptor_source_label,
                capabilities=capabilities,
                cap_sha256_applied=cap_sha256_applied,
            )
        elif not descriptor_reachable:
            capability_source = "descriptor_unreachable"

        # Reuse raw data as A2AAgentCard (avoids redundant fetch later)
        if cap_doc and cap_doc.raw_data:
            try:
                agent_card = A2AAgentCard.from_dict(cap_doc.raw_data)
                logger.debug(
                    "Parsed A2A Agent Card from descriptor response",
                    fqdn=fqdn,
                    descriptor_source=descriptor_source_label,
                    card_name=agent_card.name,
                    skills_count=len(agent_card.skills),
                )
            except Exception:
                pass  # Not an agent card format — that's fine

    # Tier 2: If cap_uri didn't yield capabilities but we parsed an
    # A2A Agent Card from it, extract skills → capabilities now
    card_caps = (
        sanitize_discovered_capabilities(
            agent_card.to_capabilities(), fqdn=fqdn, source="agent_card"
        )
        if not capabilities and agent_card and agent_card.skills
        else []
    )
    if card_caps:
        capabilities = card_caps
        capability_source = "agent_card"
        logger.debug(
            "Capabilities from A2A Agent Card (cap_uri response)",
            fqdn=fqdn,
            capabilities=capabilities,
        )

    # Tier 4: TXT record fallback (lowest priority)
    if not capabilities:
        capabilities = sanitize_discovered_capabilities(
            await _query_capabilities(fqdn), fqdn=fqdn, source="txt"
        )
        if capabilities:
            capability_source = "txt_fallback"

    # Dangling cap_sha256: a
    # `cap_sha256` value on the SVCB combined with capabilities
    # that came from TXT or nowhere is a footgun — the pin
    # isn't covering the bytes the caller will see. We keep the
    # SvcParamKey value on the record for transparency (it tells
    # consumers the operator *intended* an integrity pin) but
    # the `cap_sha256_verified` flag clearly marks whether the
    # pin was applied. Surface the dangling case as a warning
    # for log scrapers.
    if cap_sha256 is not None and not cap_sha256_applied:
        logger.warning(
            "cap_sha256 declared but not applied — record carries the "
            "SvcParamKey value but the integrity pin did not cover the "
            "capabilities returned",
            fqdn=fqdn,
            declared_cap_sha256=cap_sha256,
            capability_source=capability_source,
            warning_class="dns_aid.dangling_cap_sha256",
        )

    return _Descriptor(
        capabilities=capabilities,
        capability_source=capability_source,
        agent_card=agent_card,
        cap_sha256_applied=cap_sha256_applied,
        cap_metadata=cap_metadata,
    )


async def _try_txt_fallback(
    resolver: dns.asyncresolver.Resolver,
    fqdn: str,
    name: str,
    domain: str,
    protocol: Protocol,
    *,
    legacy_resolved: bool = False,
    strict_protocol: bool = False,
) -> AgentRecord | None:
    """Last-resort TXT-encoded fallback when SVCB / HTTPS RR aren't available.

    Used by ``_query_single_agent`` when the authoritative DNS server doesn't
    expose SVCB (older DNS appliances, smaller hosted providers, self-hosted
    DNS that hasn't adopted SVCB yet). Looks for a ``v=1`` agent record
    encoded inside a TXT RR at the same FQDN the SVCB lookup targeted —
    the draft-02 flat owner name, or the legacy -01 shape when the caller
    reached this tier via the opt-in legacy fallback (``legacy_resolved=True``
    is then stamped on the returned record, mirroring the SVCB path).

    Returns a complete :class:`AgentRecord` when a v=1 fallback record is
    present and parses cleanly. Returns ``None`` when:

    - No TXT records exist at the FQDN
    - TXT records exist but none carry a v=1 marker (the publisher only
      writes metadata TXT, no endpoint fallback)
    - Parsing fails (malformed body, missing required field)

    Coexists with metadata TXT (``capabilities=`` and friends) on the same
    FQDN: parser ignores RRs that lack ``v=`` so they fall through. More than
    one v=1 RR (out of spec) is refused with a warning, since "the first"
    would depend on RRset order.

    Mitigates the SVCB-less-DNS reach gap; mirrors the SVCB SvcParam set
    in TXT key=value form so the consumer parser stays symmetric with
    :func:`_parse_svcb_custom_params`.
    """
    from dns_aid.core._txt_fallback import parse_txt_fallback, txt_fallback_enabled

    # Opt-in, like publishing: TXT is writable by more parties than SVCB in
    # shared zones, so it is not read unless the operator turned it on.
    if not txt_fallback_enabled():
        return None

    try:
        answers = await resolver.resolve(fqdn, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except Exception as exc:  # noqa: BLE001 — fallback is best-effort
        logger.debug("txt_fallback.resolve_failed", fqdn=fqdn, error=str(exc))
        return None

    matches: list[Any] = []
    for rdata in answers:
        parsed = parse_txt_fallback(rdata.strings)
        if parsed is not None:
            matches.append(parsed)

    if not matches:
        return None
    if len(matches) > 1:
        # "Use the first" would depend on the order the resolver returns the
        # RRset in; SVCB selection is order-independent on purpose. Refuse.
        logger.warning(
            "txt_fallback.multiple_records",
            fqdn=fqdn,
            count=len(matches),
            note="refusing: more than one v=1 record at one FQDN is ambiguous",
        )
        return None
    fallback = matches[0]

    # Cross-validate the parsed ``alpn=`` against the protocol probe the
    # caller queried with. Under draft-02 the flat owner name carries no
    # protocol, so the probe is only a placeholder — but a disagreement is
    # still worth surfacing (hand-edited alpn, or a record reached via the
    # legacy -01 shape whose ``_{protocol}`` label diverged from the body).
    # Multi-value alpn (``a2a,h2``) is a list, as on the SVCB path; one
    # concatenated token would never name a protocol and always fall back
    # to the probe.
    alpn_values = [a.strip().lower() for a in (fallback.alpn or "").split(",") if a.strip()]
    if alpn_values and protocol.value not in alpn_values:
        # Debug, not warning: under draft-02 the probe is a placeholder, so
        # this fires on most flat-name lookups.
        logger.debug(
            "txt_fallback.alpn_mismatch",
            fqdn=fqdn,
            probe_protocol=protocol.value,
            txt_alpn=fallback.alpn,
            note="record signal wins after reconciliation (draft-02: protocol lives in the record)",
        )

    # Mirror the SVCB path exactly: normalize the raw bap value (scalar
    # draft-02 form; legacy comma lists collapse with a warning) and stamp
    # the record's true protocol (bap, then alpn) over the query probe so
    # TXT-sourced records label identically to SVCB-sourced ones and the
    # JWS binding check (payload.alpn == agent.protocol.value) holds.
    from dns_aid.core.bap import normalize_bap

    bap = normalize_bap(fallback.bap)
    requested = protocol
    protocol = _reconcile_protocol(protocol, bap, alpn_values)
    if strict_protocol and protocol != requested:
        # Same contract as SVCB selection: discover(name=..., protocol=mcp)
        # must not hand back an a2a agent from the TXT tier.
        logger.debug(
            "txt_fallback.protocol_mismatch",
            fqdn=fqdn,
            requested=requested.value,
            record_protocol=protocol.value,
        )
        return None

    # Same capability tiers as the SVCB path (fetch budget, cap-sha256 pin,
    # well-known fallback, cap_metadata, dangling-pin warning). The TXT tier
    # inside reads ``capabilities=`` metadata strings and ignores the v=1
    # record itself.
    descriptor = await _resolve_descriptor(
        fqdn, fallback.target, fallback.cap, fallback.cap_sha256, fallback.well_known
    )
    if descriptor is None:
        return None  # cap-sha256 mismatch: refuse, exactly like SVCB

    logger.info(
        "Resolved agent via TXT fallback (SVCB unavailable)",
        fqdn=fqdn,
        target=fallback.target,
        port=fallback.port,
    )

    # TXT bodies are attacker-shapable free text: a record can pass the
    # wire-format parser yet still trip an AgentRecord field validator
    # (underscore target, oversized connect-meta, ...). Catch that case
    # HERE with a specific event so operators can tell "TXT present but
    # model-invalid" apart from a plain DNS miss — the outer
    # _query_single_agent handler would otherwise swallow it at debug as
    # a generic query failure.
    from pydantic import ValidationError as PydanticValidationError

    try:
        return AgentRecord(
            name=name,
            domain=domain,
            protocol=protocol,
            target_host=fallback.target,
            port=fallback.port,
            ipv4_hint=fallback.ipv4hint,
            ipv6_hint=fallback.ipv6hint,
            capabilities=descriptor.capabilities,
            legacy_resolved=legacy_resolved,
            cap_uri=fallback.cap,
            cap_sha256=fallback.cap_sha256,
            cap_sha256_verified=descriptor.cap_sha256_applied,
            cap_metadata=descriptor.cap_metadata,
            well_known_path=fallback.well_known,
            bap=bap,
            policy_uri=fallback.policy,
            realm=fallback.realm,
            sig=fallback.sig,
            connect_class=fallback.connect_class,
            connect_meta=fallback.connect_meta,
            enroll_uri=fallback.enroll_uri,
            capability_source=descriptor.capability_source,
            endpoint_source="dns_txt_fallback",
            agent_card=descriptor.agent_card,
        )
    except PydanticValidationError as exc:
        logger.warning(
            "txt_fallback.model_rejected",
            fqdn=fqdn,
            target=fallback.target,
            error=str(exc),
            note="TXT v=1 record parsed but failed AgentRecord validation; skipping",
        )
        return None


async def _query_capabilities(fqdn: str) -> list[str]:
    """Query TXT record for agent capabilities (fallback only).

    Per DNS-AID draft-01 Section 4.4.3, rich agent metadata (description,
    use_cases, category) is sourced from the **capability document** fetched
    via the ``cap`` SVCB parameter URI, or from the HTTP index
    (``/.well-known/agent-index.json``).

    This TXT parser intentionally extracts only ``capabilities=`` as a
    lightweight fallback when neither cap URI nor HTTP index is available.
    The publisher writes description/use_cases/category to TXT for human
    readability (``dig TXT``), but the discoverer does NOT parse them here —
    that metadata should come from the structured cap document or HTTP index.
    """
    capabilities = []

    try:
        resolver = make_resolver()
        answers = await resolver.resolve(fqdn, "TXT")

        for rdata in answers:
            # TXT records can have multiple strings
            for txt_string in rdata.strings:
                txt = txt_string.decode("utf-8")
                if txt.startswith("capabilities="):
                    caps = txt[len("capabilities=") :]
                    capabilities.extend(caps.split(","))

    except Exception:
        pass  # TXT record is optional

    return capabilities


def _build_index_tasks(
    index_entries: list[Any],
    protocol: Protocol | None,
    query_fn: Any,
) -> list[Any]:
    """Build async tasks from index entries, filtering by protocol."""
    tasks = []
    for entry in index_entries:
        try:
            entry_protocol = Protocol(entry.protocol.lower())
        except ValueError:
            continue
        if protocol and entry_protocol != protocol:
            continue
        tasks.append(query_fn(entry.name, entry_protocol))
    return tasks


def _reconcile_protocol(
    probe: Protocol, bap: str | None, alpn: str | list[str] | None = None
) -> Protocol:
    """Resolve an agent's true protocol from its SVCB record.

    Under draft-02 the protocol lives in the SVCB record, not the FQDN, so
    ``probe`` (the protocol used to shape the query — the flat-owner SVCB
    lookup is protocol-independent) is only a placeholder. Prefer the
    record's own signal in order: the ``bap`` token (draft §5.1), then each
    ``alpn`` id (dns-aid-core's canonical carrier; a record may list more
    than one). Return the first candidate that names a protocol we model;
    fall back to ``probe`` when none do — so a malformed bap, an unknown
    alpn (e.g. raw ``h2`` / ``h3``), or an empty record never raises and
    never lets an unparseable bap mask a usable alpn. Mirrors the indexer's
    ``bap or alpn`` rule and keeps ``AgentRecord.protocol`` consistent with
    the signed ``alpn`` the JWS binding check compares against.
    """
    return _explicit_protocol(bap, alpn) or probe


def _explicit_protocol(bap: str | None, alpn: str | list[str] | None = None) -> Protocol | None:
    """The protocol a record names itself (bap, then alpn), or ``None``."""
    from dns_aid.core.bap import split_bap_token

    candidates: list[str] = []
    bap_token = split_bap_token(bap)[0]
    if bap_token:
        candidates.append(bap_token)
    if isinstance(alpn, str):
        candidates.append(alpn)
    elif alpn:
        candidates.extend(alpn)

    for candidate in candidates:
        if candidate:
            try:
                return Protocol(candidate.strip().lower())
            except ValueError:
                continue
    return None


def _collect_agent_results(results: list[Any]) -> list[AgentRecord]:
    """Filter gather results for AgentRecords, deduped by (FQDN, protocol).

    Under draft-02 the flat-owner SVCB query is protocol-independent, so the
    common-name fallback probes the same owner once per candidate protocol;
    after protocol reconciliation those probes return the same agent, which
    would otherwise appear twice. Dedup on (normalized FQDN, protocol)
    collapses the duplicates while preserving genuinely distinct agents —
    including legacy -01 records that share a flat FQDN but carry different
    protocols in their nested owner name.
    """
    seen: set[tuple[str, str]] = set()
    agents: list[AgentRecord] = []
    for r in results:
        if not isinstance(r, AgentRecord):
            continue
        key = (r.fqdn.rstrip(".").lower(), r.protocol.value)
        if key in seen:
            continue
        seen.add(key)
        agents.append(r)
    return agents


async def _discover_agents_in_zone(
    domain: str,
    protocol: Protocol | None = None,
    *,
    allow_legacy: bool | None = None,
) -> list[AgentRecord]:
    """
    Discover all agents in a domain's _agents zone.

    First tries the TXT index at _index._agents.{domain} via direct DNS query.
    Falls back to probing hardcoded common names if the index is unavailable.

    Each owner yields one AgentRecord per agent protocol it publishes
    (draft-02 §3.1.1), whichever protocol the index entry names. With
    ``protocol`` set, only records for that protocol are returned; the
    filter applies to the record's own bap/alpn, so an owner listed in the
    index as ``x:a2a`` that also publishes mcp is found by
    ``protocol=mcp``, and an a2a record is never returned for it.
    """
    from dns_aid.core.indexer import read_index_via_dns

    index_entries = await read_index_via_dns(domain)

    sem = asyncio.Semaphore(20)
    queried: set[tuple[str, Protocol]] = set()

    async def _query_with_sem(name: str, proto: Protocol) -> list[AgentRecord]:
        probe = protocol or proto
        key = (name.lower(), probe)
        if key in queried:
            return []
        queried.add(key)
        async with sem:
            return await _query_owner_agents(domain, name, probe, allow_legacy=allow_legacy)

    if index_entries:
        logger.debug(
            "Using TXT index for discovery",
            domain=domain,
            entry_count=len(index_entries),
        )
        # Query every indexed owner: the index names one protocol per entry
        # but the owner may publish more, so filter on the records instead.
        tasks = _build_index_tasks(index_entries, None, _query_with_sem)
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return _filter_by_protocol(_collect_agent_results(_flatten_results(results)), protocol)

    # Fallback: probe hardcoded common names
    logger.debug("No TXT index found, falling back to common name probing", domain=domain)

    common_names = [
        "chat",
        "assistant",
        "network",
        "data-cleaner",
        "index",
        "multiagent",
        "api",
        "help",
        "support",
        "agent",
    ]

    protocols_to_try = [protocol] if protocol else [Protocol.MCP, Protocol.A2A]

    tasks = []
    for proto in protocols_to_try:
        for agent_name in common_names:
            tasks.append(_query_with_sem(agent_name, proto))

    results = await asyncio.gather(*tasks, return_exceptions=True)
    return _filter_by_protocol(_collect_agent_results(_flatten_results(results)), protocol)


def _flatten_results(results: list[Any]) -> list[Any]:
    """Flatten gather results where each task returned a list of records."""
    flat: list[Any] = []
    for r in results:
        if isinstance(r, list):
            flat.extend(r)
        else:
            flat.append(r)
    return flat


def _filter_by_protocol(agents: list[AgentRecord], protocol: Protocol | None) -> list[AgentRecord]:
    """Keep only records whose (reconciled) protocol is ``protocol``."""
    if protocol is None:
        return agents
    return [a for a in agents if a.protocol == protocol]


def _parse_fqdn(fqdn: str) -> tuple[str | None, str | None]:
    """
    Parse agent name and protocol from a DNS-AID FQDN.

    Thin projection over :func:`dns_aid.core.fqdn.parse_dnsaid_fqdn`
    that drops the domain component; callers needing the domain too
    should use the parent function directly.
    """
    from dns_aid.core.fqdn import parse_dnsaid_fqdn

    parsed = parse_dnsaid_fqdn(fqdn)
    if parsed is None:
        return None, None
    return parsed.name, parsed.protocol


def _validated_trust_manifest(
    http_agent: HttpIndexAgent, serving_domain: str | None = None
) -> TrustManifest | None:
    """Validate an ARD trustManifest wire dict at the AgentRecord boundary.

    Invalid manifests never fail the agent — they degrade to ``None``
    with a structured warning (feature contract C5).

    Two warning-only trust signals are emitted (the manifest is always
    passed through — it is unverified claims, not verified here):

    * ``ard_trust_identity_mismatch`` — the ARD spec's alignment rule:
      the trust identity's domain MUST align with the URN's ``<publisher>``
      domain. Both fields live in the same (untrusted) catalog, so this
      only catches an internally-inconsistent manifest.

    * ``ard_trust_foreign_publisher`` — the URN publisher does not align
      with ``serving_domain`` (the domain that actually served the catalog
      over TLS — the only value with a real trust root). This is the true
      impersonation signal: a catalog on ``evil.com`` asserting
      ``urn:air:acme.com``/``spiffe://acme.com`` fires here. It may also be
      legitimate cross-publisher federation, so it is advisory: operators
      must verify (future work anchors this in DNSSEC/DANE).

    Identity schemes we can't parse (``identityType: other``) skip the
    identity check.
    """
    if http_agent.trust_manifest is None:
        return None
    manifest = TrustManifest.from_wire(http_agent.trust_manifest)
    if manifest is None:
        logger.warning(
            "http_index.ard_trust_manifest_invalid",
            agent=http_agent.name,
            identifier=http_agent.identifier,
        )
        return None

    if http_agent.identifier:
        _, publisher = _name_from_urn(http_agent.identifier)
        identity_domain = _ard_identity_domain(manifest.identity)
        if publisher and identity_domain and not _ard_domains_aligned(identity_domain, publisher):
            logger.warning(
                "http_index.ard_trust_identity_mismatch",
                agent=http_agent.name,
                identifier=http_agent.identifier,
                identity=manifest.identity,
                identity_domain=identity_domain,
                publisher=publisher,
            )
        if (
            serving_domain
            and publisher
            and not _ard_domains_aligned(publisher, serving_domain.lower().rstrip("."))
        ):
            logger.warning(
                "http_index.ard_trust_foreign_publisher",
                agent=http_agent.name,
                identifier=http_agent.identifier,
                identity=manifest.identity,
                publisher=publisher,
                serving_domain=serving_domain,
            )
    return manifest


def _enrich_from_http_index(agent: AgentRecord, http_agent: HttpIndexAgent) -> None:
    """Merge HTTP index metadata into a DNS-discovered agent record."""
    if http_agent.description:
        agent.description = http_agent.description
    if (
        http_agent.capability
        and http_agent.capability.modality
        and http_agent.capability.modality not in agent.use_cases
    ):
        agent.use_cases.append(f"modality:{http_agent.capability.modality}")

    # Merge HTTP index capabilities (only if agent has none from higher-priority source)
    index_caps = (
        sanitize_discovered_capabilities(
            http_agent.capability.capabilities, agent=agent.name, source="http_index"
        )
        if http_agent.capability
        else []
    )
    if not agent.capabilities and index_caps:
        agent.capabilities = index_caps
        agent.capability_source = (
            "ard_catalog" if http_agent.source_format == "ard" else "http_index"
        )
        logger.debug(
            "Merged HTTP index capabilities",
            agent=agent.name,
            capabilities=agent.capabilities,
        )

    # Preserve ARD trust manifest on DNS-discovered agents too — the
    # catalog is enriching an authoritative DNS answer.
    if http_agent.trust_manifest is not None and agent.trust_manifest is None:
        agent.trust_manifest = _validated_trust_manifest(
            http_agent, http_agent.served_host or agent.domain
        )

    if http_agent.endpoint and not agent.endpoint_override:
        parsed = urlparse(http_agent.endpoint)
        if parsed.path and parsed.path != "/":
            agent.endpoint_override = http_agent.endpoint
            # `dns_svcb_enriched`, NOT `http_index`. This record came from a real
            # SVCB answer and only its endpoint path was enriched from the index.
            # Labelling it as a catalog source removed it from dnssec_scope, and
            # because `all({}.values())` is True that made require_dnssec pass
            # with zero DNSSEC queries -- and min_dnssec and the DANE gate read
            # the same field. One relabel silently voided three guarantees on a
            # record that came from DNS.
            agent.endpoint_source = "dns_svcb_enriched"
            logger.debug(
                "Merged HTTP index endpoint path",
                agent=agent.name,
                endpoint=http_agent.endpoint,
            )


async def _process_http_agent(
    http_agent: HttpIndexAgent,
    domain: str,
    protocol: Protocol | None,
    name: str | None,
) -> AgentRecord | None:
    """Process a single HTTP index entry: parse FQDN, filter, resolve via DNS."""
    if name and http_agent.name != name:
        return None

    # ARD catalog entries carry artifact locators (card URLs), not DNS-AID
    # FQDNs — route them through the ARD path instead of FQDN parsing.
    if http_agent.source_format == "ard":
        return await _process_ard_agent(http_agent, domain, protocol)

    dns_agent_name, fqdn_protocol_str = _parse_fqdn(http_agent.fqdn)
    if not dns_agent_name:
        logger.debug(
            "Cannot parse FQDN from HTTP index entry",
            agent=http_agent.name,
            fqdn=http_agent.fqdn,
        )
        return None

    # Under draft-02 the flat and walkable FQDN shapes don't carry the agent
    # protocol, and the flat-owner SVCB query is protocol-independent: the
    # probe only shapes the query and labels a record that names no protocol
    # itself. The record's bap/alpn is authoritative. The index's declared
    # protocols are a hint for the probe, never a gate on the DNS lookup:
    # a caller filter is applied to the DNS-reconciled result (#277).
    http_only_protocol: Protocol | None
    require_dns_signal = False
    if fqdn_protocol_str:
        try:
            candidate_protocols = [Protocol(fqdn_protocol_str)]
        except ValueError:
            logger.debug(
                "Unknown protocol in HTTP index FQDN",
                agent=http_agent.name,
                protocol=fqdn_protocol_str,
            )
            return None
        # Apply caller-side protocol filter when the FQDN carries the protocol.
        if protocol and candidate_protocols[0] != protocol:
            return None
        http_only_protocol = candidate_protocols[0]
    elif http_agent.protocols:
        declared: list[Protocol] = []
        for value in http_agent.protocols:
            if not isinstance(value, str):
                continue
            try:
                declared_protocol = Protocol(value.lower())
            except ValueError:
                continue
            if declared_protocol not in declared:
                declared.append(declared_protocol)
        if declared:
            # A caller's filter selects the DNS record even when the index
            # omits it. In that case DNS must name the protocol itself: an
            # unnamed record must not be relabelled against the declaration.
            probe = protocol if protocol is not None else declared[0]
            candidate_protocols = [probe]
            http_only_protocol = probe if protocol is None or protocol in declared else None
            require_dns_signal = protocol is not None and protocol not in declared
        else:
            # Nothing we support is declared. DNS may still name a protocol we
            # model, so ask it, but keep the result only if the record itself
            # names one: an unsupported declaration must not become a guessed
            # MCP agent, from DNS or from HTTP-only data.
            candidate_protocols = [protocol] if protocol else [Protocol.MCP, Protocol.A2A]
            http_only_protocol = None
            require_dns_signal = True
    elif protocol is not None:
        candidate_protocols = [protocol]
        http_only_protocol = protocol
    else:
        candidate_protocols = [Protocol.MCP, Protocol.A2A]
        http_only_protocol = None  # set from the probe that answered, below

    agent_protocol = candidate_protocols[0]
    agent = None
    for proto in candidate_protocols:
        evidence = _DNSProtocolEvidence()
        agent = await _query_single_agent(
            domain,
            dns_agent_name,
            proto,
            strict_protocol=protocol is not None,
            protocol_evidence=evidence,
        )
        if agent:
            if require_dns_signal and evidence.explicit_protocol is None:
                logger.debug(
                    "HTTP index entry requires an explicit DNS protocol",
                    agent=http_agent.name,
                    declared=http_agent.protocols,
                )
                return None
            agent_protocol = proto
            break
        if evidence.protocol_mismatch:
            # DNS answered, but no record matched the requested protocol. Do
            # not turn a strict mismatch into an HTTP-only matching agent.
            return None

    if agent:
        # DNS reconciliation may have changed the probe; never return a
        # different protocol from the one the caller explicitly requested.
        if protocol is not None and agent.protocol != protocol:
            return None
        _enrich_from_http_index(agent, http_agent)
        return agent

    if require_dns_signal or (http_agent.protocols and http_only_protocol is None):
        return None

    logger.debug(
        "DNS lookup failed for HTTP index agent, using HTTP data only",
        agent=http_agent.name,
        fqdn=http_agent.fqdn,
    )
    return _http_agent_to_record(
        http_agent, domain, dns_agent_name, http_only_protocol or agent_protocol
    )


# Cap tools/skills lifted from a fetched ARD card onto a record.
_MAX_ARD_CARD_CAPABILITIES = 256


async def _apply_ard_card(record: AgentRecord, http_agent: HttpIndexAgent) -> None:
    """Resolve an ARD entry's artifact (its card) into the discovered record.

    Per ARD §3.4 an entry carries its agent's card by exactly one of ``data``
    (the card inline) or ``url`` (a locator to fetch it). Per §4.2.1 the entry's
    ``identifier`` is an abstract, stable name — NOT a network locator — so the
    real service endpoint comes from the card, never from the identifier. This
    reads the inline card directly, or dereferences the card URL (SSRF-guarded +
    size-capped via ``fetch_cap_document``; redirects refused since the URL is
    catalog-controlled), then sets the real endpoint, skills/tools →
    capabilities, and auth.

    Best-effort: on any failure the record keeps its catalog-level data. Runs
    under the shared per-agent Semaphore, so N card fetches are already bounded.
    """
    source: Literal["ard_card", "ard_inline"]
    if http_agent.card_data is not None:
        raw = http_agent.card_data
        source = "ard_inline"
    elif http_agent.card_url:
        try:
            cap_doc = await asyncio.wait_for(
                fetch_cap_document(http_agent.card_url, follow_redirects=False),
                timeout=_DESCRIPTOR_FETCH_BUDGET_SECONDS,
            )
        except Exception as e:  # noqa: BLE001 — a bad card must not drop the agent
            logger.debug(
                "ard_card.fetch_error", agent=record.name, url=http_agent.card_url, error=str(e)
            )
            return
        if not cap_doc or not cap_doc.raw_data:
            return
        raw = cap_doc.raw_data
        source = "ard_card"
    else:
        return

    def _set_endpoint(url: str) -> None:
        parsed = urlparse(url)
        if not parsed.hostname:
            return
        record.endpoint_override = url
        record.endpoint_source = source
        record.target_host = parsed.hostname
        record.port = parsed.port or 443

    if record.protocol == Protocol.A2A:
        try:
            card = A2AAgentCard.from_dict(raw)
        except Exception:  # noqa: BLE001 — not a valid A2A card; keep catalog data
            return
        record.agent_card = card
        # endpoint_for falls back to supportedInterfaces when the card
        # carries no top-level url, which is every A2A 1.0 card. Without
        # the fallback the entry keeps the endpoint _http_agent_to_record
        # derived from the catalog -- the identifier-as-locator this
        # function exists to avoid. JSONRPC only: that is what the SDK's
        # A2A handler speaks, so a gRPC or HTTP+JSON URL would not work.
        card_endpoint = card.endpoint_for("JSONRPC")
        if card_endpoint:
            _set_endpoint(card_endpoint)
        card_caps = sanitize_discovered_capabilities(
            card.to_capabilities(), agent=record.name, source="ard_card"
        )[:_MAX_ARD_CARD_CAPABILITIES]
        if card_caps:
            record.capabilities = card_caps
            record.capability_source = "agent_card"
        if card.authentication and card.authentication.schemes:
            record.auth_type, record.auth_config = card.authentication.sdk_auth()
        logger.debug("ard_card.applied", agent=record.name, protocol="a2a", source=source)
    else:  # MCP server card — no typed parser exists; extract minimally
        endpoint = raw.get("endpoint") or raw.get("url")
        if isinstance(endpoint, str) and endpoint.startswith("https://"):
            _set_endpoint(endpoint)
        tools = raw.get("tools")
        if isinstance(tools, list) and tools:
            names = [t.get("name") if isinstance(t, dict) else t for t in tools]
            names = sanitize_discovered_capabilities(
                [n for n in names if n], agent=record.name, source="ard_card_tools"
            )[:_MAX_ARD_CARD_CAPABILITIES]
            if names:
                record.capabilities = names
                record.capability_source = "agent_card"
        logger.debug("ard_card.applied", agent=record.name, protocol="mcp", source=source)


async def _process_ard_agent(
    http_agent: HttpIndexAgent,
    domain: str,
    protocol: Protocol | None,
) -> AgentRecord | None:
    """Resolve an ARD ai-catalog entry via its artifact (the card).

    Per ARD §4.2.1 the entry's ``identifier`` is an abstract, stable name — not
    a network locator — so we do NOT synthesize ``{name}.{domain}`` and prefer a
    DNS SVCB lookup for it (that re-conflates identity with location, the exact
    anti-pattern §4.2.1 warns against). The endpoint/skills/auth come from the
    entry's card (§3.4): inline ``data`` or a dereferenced ``url``.

    DNS-AID's authoritative-DNS discovery stays a separate plane — the pure-DNS
    ``discover(domain)`` path (SVCB records) and the DNSSEC-signed
    ``_catalog._agents`` pointer — never reached by guessing a hostname from a
    catalog identifier.
    """
    proto_str = http_agent.primary_protocol
    if not proto_str:
        return None
    try:
        ard_protocol = Protocol(proto_str.lower())
    except ValueError:
        logger.debug(
            "Unknown protocol for ARD entry",
            agent=http_agent.name,
            identifier=http_agent.identifier,
            protocol=proto_str,
        )
        return None
    if protocol and ard_protocol != protocol:
        return None

    record = _http_agent_to_record(http_agent, domain, http_agent.name, ard_protocol)
    if record is None:
        return None
    # Resolve the real endpoint/skills/auth from the entry's card artifact.
    await _apply_ard_card(record, http_agent)
    return record


async def _pointer_dnssec_validated(pointer: PointerResolution) -> bool:
    """True when the catalog pointer record is DNSSEC-authenticated.

    Validates the pointer's OWN DNS name (``_catalog._agents`` /
    ``_index._agents``) with the library's canonical AD-flag check
    (``validator._check_dnssec``) — the same mechanism the pure-DNS
    ``require_dnssec`` path uses. Trust model + precondition are identical: the
    AD flag is trustworthy only with a validating resolver over a secured path
    (localhost / DoT / DoH); otherwise this returns False and the off-domain
    pointer is not trusted via DNSSEC (it may still be followed via JWS).
    """
    from dns_aid.core.validator import _check_dnssec

    return await _check_dnssec(pointer.pointer_fqdn)


async def _discover_via_http_index(
    domain: str,
    protocol: Protocol | None = None,
    name: str | None = None,
    verify_signatures: bool = False,
    trust_dnssec_pointers: bool = False,
) -> list[AgentRecord]:
    """
    Discover agents via an ARD catalog / HTTP index endpoint.

    Resolves the catalog location, applies the pointer trust decision, fetches
    the catalog, and processes each entry (legacy entries resolve via their
    FQDN; ARD entries via their card).

    Trust: a ``_catalog._agents`` / ``_index._agents`` DNS pointer whose target
    is the queried domain (or a subdomain) is followed — TLS binds it to the
    domain. A pointer to a *different* domain is followed only when
    (``verify_signatures``) the catalog's records JWS-verify against the queried
    domain's JWKS (unverified records are then dropped), or (``trust_dnssec_pointers``,
    opt-in) the pointer record is DNSSEC-validated; otherwise it is ignored and
    discovery falls back to the queried domain's own well-known catalog. JWS is
    the default off-domain anchor (resolver-independent); DNSSEC-pointer trust is
    opt-in because the AD flag is only trustworthy with a validating resolver over
    a secure path. DNSSEC is never required for on-domain hosting.
    """
    # Resolve the pointer (location + trust signals), then decide whether the
    # declared catalog location may be trusted.
    pointer = await resolve_catalog_pointer_detail(domain)
    catalog_url: str | None = None
    off_domain_trust: str | None = None
    if pointer is not None:
        if is_on_domain(pointer.target_host, domain):
            catalog_url = pointer.url  # on-domain: TLS binds it to the queried domain
        elif trust_dnssec_pointers and await _pointer_dnssec_validated(pointer):
            # Off-domain, the caller opted into DNSSEC-pointer trust, AND the
            # pointer record is DNSSEC-validated (validator._check_dnssec on the
            # pointer's own name). Opt-in (default off): the AD flag is only
            # trustworthy with a validating resolver over a secure path, and this
            # follows an attacker-influenceable redirect to a foreign host.
            catalog_url = pointer.url
            off_domain_trust = "dnssec"
            logger.info(
                "catalog_pointer.off_domain_followed",
                domain=domain,
                target_host=pointer.target_host,
                basis="dnssec",
            )
        elif verify_signatures:
            # Off-domain: fetch it, but its records must JWS-verify against the
            # queried domain's JWKS (checked in _apply_post_discovery); any that
            # do not verify are dropped (_drop_unverified_off_domain).
            catalog_url = pointer.url
            off_domain_trust = "jws"
            logger.info(
                "catalog_pointer.off_domain_followed",
                domain=domain,
                target_host=pointer.target_host,
                basis="jws",
            )
        else:
            logger.info(
                "catalog_pointer.off_domain_untrusted",
                domain=domain,
                target_host=pointer.target_host,
                message=(
                    "off-domain catalog pointer is not JWS-authenticated (and "
                    "DNSSEC-pointer trust is not enabled); ignoring it and falling "
                    "back to the on-domain well-known catalog"
                ),
            )

    result = await fetch_http_index_result_or_empty(domain, catalog_url=catalog_url)
    http_agents = result.agents
    served_host = result.served_host or domain

    # Trust basis. An off-domain follow (dnssec/jws) holds only if a genuine
    # off-domain host actually served. If the fetch fell through to the
    # on-domain well-known path (served host is the domain or a subdomain), the
    # served catalog is TLS-bound to the queried domain. An unknown/empty served
    # host under an off-domain follow is treated as off-domain — fail closed, so
    # an unverified off-domain record can never surface as tls_domain.
    sh = result.served_host
    if off_domain_trust and (not sh or not is_on_domain(sh, domain)):
        catalog_trust = off_domain_trust
    else:
        catalog_trust = "tls_domain"

    if not http_agents:
        logger.debug("No agents found in HTTP index", domain=domain)
        return []

    # Anchor the foreign-publisher trust check on the host that actually served
    # the catalog over TLS (not the query domain) by stamping it on each entry.
    for ha in http_agents:
        ha.served_host = served_host

    logger.debug(
        "HTTP index fetched",
        domain=domain,
        agent_count=len(http_agents),
        served_host=served_host,
        catalog_trust=catalog_trust,
    )

    # Mirror the DNS-index path's concurrency pattern: cap fan-out with a
    # Semaphore and dispatch via asyncio.gather.
    sem = asyncio.Semaphore(20)

    async def _process_with_sem(ha: HttpIndexAgent) -> AgentRecord | None:
        async with sem:
            return await _process_http_agent(ha, domain, protocol, name)

    tasks = [_process_with_sem(ha) for ha in http_agents]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    records = _collect_agent_results(results)
    # Surface the trust basis by which the catalog was served (FR-009).
    for rec in records:
        rec.catalog_trust = catalog_trust
    return records


def _http_agent_to_record(
    http_agent: HttpIndexAgent,
    domain: str,
    dns_name: str | None = None,
    dns_protocol: Protocol | None = None,
) -> AgentRecord | None:
    """
    Convert HttpIndexAgent to AgentRecord.

    Used as fallback when DNS SVCB lookup fails.
    Protocol is extracted from FQDN by the caller; only falls back
    to http_agent.primary_protocol if not provided.
    """
    # Use caller-provided protocol (from FQDN), or fall back to HTTP index field
    if dns_protocol:
        agent_protocol = dns_protocol
    else:
        proto_str = http_agent.primary_protocol
        if not proto_str:
            return None
        try:
            agent_protocol = Protocol(proto_str.lower())
        except ValueError:
            return None

    agent_name = dns_name or http_agent.name

    # Use direct endpoint if provided in HTTP index
    if http_agent.endpoint:
        from urllib.parse import urlparse

        parsed = urlparse(http_agent.endpoint)
        target_host = parsed.netloc.split(":")[0] if parsed.netloc else domain
        port = parsed.port or 443
    else:
        # Default to domain
        target_host = domain
        port = 443

        # If FQDN is a non-standard hostname (not _agents format), use it as target
        if (
            http_agent.fqdn
            and "._agents." not in http_agent.fqdn
            and not http_agent.fqdn.startswith("_")
        ):
            target_host = http_agent.fqdn.rstrip(".")

    # Extract capabilities from HTTP index if available
    is_ard = http_agent.source_format == "ard"
    http_capabilities: list[str] = []
    cap_source: CapabilitySource = "ard_catalog" if is_ard else "none"
    if http_agent.capability and http_agent.capability.capabilities:
        # Sanitize before labelling: an all-invalid list must not leave an
        # empty record marked http_index (#344 review).
        http_capabilities = sanitize_discovered_capabilities(
            http_agent.capability.capabilities, agent=http_agent.name, source="http_index"
        )
    if http_capabilities:
        if not is_ard:
            cap_source = "http_index"

    return AgentRecord(
        name=agent_name,
        domain=domain,
        protocol=agent_protocol,
        target_host=target_host,
        port=port,
        capabilities=http_capabilities,
        capability_source=cap_source,
        description=http_agent.description,
        use_cases=list(http_agent.use_cases),
        endpoint_override=http_agent.endpoint,
        endpoint_source="http_index_fallback",
        sig=http_agent.sig,
        trust_manifest=(
            _validated_trust_manifest(http_agent, http_agent.served_host or domain)
            if is_ard
            else None
        ),
    )


def _apply_agent_card(agent: AgentRecord, card: A2AAgentCard) -> None:
    """Apply A2A Agent Card data to an agent record.

    Stores the card, wires skills → capabilities (if not already set),
    extracts endpoint paths from card metadata, and populates auth
    metadata from the card's authentication field.
    """
    agent.agent_card = card

    # Wire agent card skills → capabilities. Preserve higher-trust
    # provenance: cap_uri (draft §6.1 normative locator) and well_known
    # (RFC 8615 locator, also normative in -02) both record the actual
    # descriptor source. Overwriting them with "agent_card" here would
    # erase the fact that the operator declared a specific fetch path —
    # downstream consumers use capability_source for trust/audit calls.
    # Sanitize before the gate: assigning an all-invalid skill list would
    # replace valid TXT / index capabilities with [] and relabel the source.
    card_caps = (
        sanitize_discovered_capabilities(
            card.to_capabilities(), agent=agent.name, source="agent_card"
        )
        if card.skills and agent.capability_source not in ("cap_uri", "well_known")
        else []
    )
    if card_caps:
        agent.capabilities = card_caps
        agent.capability_source = "agent_card"
        logger.debug(
            "Capabilities from A2A Agent Card skills",
            agent=agent.name,
            capabilities=agent.capabilities,
        )

    # Extract endpoint path from card metadata if available
    endpoints = card.metadata.get("endpoints")
    if isinstance(endpoints, dict) and not agent.endpoint_override:
        protocol_key = agent.protocol.value  # "mcp", "a2a", "https"
        path = endpoints.get(protocol_key)
        if path and isinstance(path, str):
            agent.endpoint_override = f"https://{agent.target_host}:{agent.port}{path}"
            agent.endpoint_source = "dns_svcb_enriched"
            logger.debug(
                "Enriched agent endpoint from agent card",
                agent=agent.name,
                endpoint=agent.endpoint_override,
                path=path,
            )

    # A2A 1.0 carries neither the `endpoints` block (a dns-aid convention,
    # not an A2A field) nor a top-level url: supportedInterfaces is the only
    # place the path lives. Read it only for A2A agents, only for that 1.0
    # shape (0.2/0.3 cards resolve exactly as before), and only when nothing
    # above resolved a path. Cards are fetched per host, so without the
    # protocol check an MCP agent sharing the host would pick up the A2A path.
    #
    # The SVCB record is the authority for *where* the agent is, the card only
    # for *which path* on it: the path is taken from the card and the DNS
    # host:port kept, like the `endpoints` block. An interface on another
    # host is an internal runtime URL or a redirection the DNS owner never
    # signed for, so it is logged and dropped rather than followed.
    if agent.protocol == Protocol.A2A and not card.url and not agent.endpoint_override:
        card_endpoint = card.endpoint_for("JSONRPC")
        if card_endpoint:
            parsed = urlparse(card_endpoint)
            card_host = (parsed.hostname or "").casefold()
            if card_host == agent.target_host.casefold().rstrip("."):
                path = parsed.path or "/"
                if parsed.query:
                    path = f"{path}?{parsed.query}"
                agent.endpoint_override = f"https://{agent.target_host}:{agent.port}{path}"
                agent.endpoint_source = "dns_svcb_enriched"
                logger.debug(
                    "Enriched agent endpoint from agent card interfaces",
                    agent=agent.name,
                    endpoint=agent.endpoint_override,
                    path=path,
                )
            else:
                logger.debug(
                    "Agent card interface is off-host; keeping the DNS endpoint",
                    agent=agent.name,
                    card_host=card_host,
                    dns_host=agent.target_host,
                )

    # Extract auth metadata from card (A2A format)
    # Only populate if not already set (DNS-AID native AuthSpec takes precedence)
    if not agent.auth_type and card.authentication and card.authentication.schemes:
        agent.auth_type, agent.auth_config = card.authentication.sdk_auth()
        logger.debug(
            "Auth metadata from A2A Agent Card",
            agent=agent.name,
            auth_type=agent.auth_type,
        )

    # Check if card metadata contains DNS-AID native auth (aid_version present)
    # Some agents serve DNS-AID native format at agent-card.json
    if not agent.auth_type:
        _apply_auth_from_metadata(agent, card.metadata)

    logger.debug(
        "Applied A2A Agent Card to agent",
        agent=agent.name,
        card_name=card.name,
        skills_count=len(card.skills),
    )


def _apply_auth_from_metadata(agent: AgentRecord, metadata: dict) -> None:
    """Extract auth from DNS-AID native metadata (``aid_version`` discriminator).

    DNS-AID native documents embed a full ``auth`` object with ``type``,
    ``location``, ``header_name``, ``oauth_discovery``, etc.  This is
    richer than A2A's ``authentication.schemes`` list and always takes
    precedence when present.
    """
    auth_data = metadata.get("auth")
    if not isinstance(auth_data, dict):
        return

    auth_type = auth_data.get("type")
    if not auth_type or auth_type == "none":
        return

    # Validate against known auth types to prevent malicious metadata
    # from injecting arbitrary auth_type values that would only fail
    # at invocation time with a confusing error.
    from dns_aid.sdk.auth.registry import _REGISTRY, _ZTAIP_ALIASES

    normalized = _ZTAIP_ALIASES.get(str(auth_type), str(auth_type))
    if normalized not in _REGISTRY:
        logger.warning(
            "Unknown auth_type in metadata — skipping",
            agent=agent.name,
            auth_type=auth_type,
            supported=sorted(_REGISTRY.keys()),
        )
        return

    # Build auth_config from all non-type fields, excluding None values
    auth_config = {k: v for k, v in auth_data.items() if k != "type" and v is not None}

    agent.auth_type = str(auth_type)
    agent.auth_config = auth_config if auth_config else None
    logger.debug(
        "Auth metadata from DNS-AID native format",
        agent=agent.name,
        auth_type=agent.auth_type,
        config_keys=list(auth_config.keys()) if auth_config else [],
    )


async def _enrich_agents_with_endpoint_paths(agents: list[AgentRecord]) -> None:
    """
    Enrich discovered agents with data from .well-known/agent-card.json (A2A Agent Card).

    For agents without an endpoint_override, fetches .well-known/agent-card.json
    from their target host and:
    1. Extracts protocol-specific endpoint path (e.g., endpoints.mcp = "/mcp")
    2. Stores the full A2AAgentCard on the agent for skills, auth, etc.

    Modifies agents in place. Failures are silently skipped.
    """
    # Only enrich agents that don't already have an endpoint_override
    agents_to_enrich = [a for a in agents if not a.endpoint_override]
    if not agents_to_enrich:
        return

    # Apply already-fetched agent cards (from cap_uri optimization) to
    # agents that need endpoint enrichment but already have card data
    for agent in agents_to_enrich:
        if agent.agent_card:
            _apply_agent_card(agent, agent.agent_card)

    # Filter to agents still needing a fetch (no agent_card yet)
    agents_needing_fetch = [a for a in agents_to_enrich if not a.agent_card]
    if not agents_needing_fetch:
        return

    # Deduplicate by target_host to avoid redundant fetches
    hosts_to_agents: dict[str, list[AgentRecord]] = {}
    for agent in agents_needing_fetch:
        hosts_to_agents.setdefault(agent.target_host, []).append(agent)

    # Fetch .well-known/agent-card.json concurrently for all unique hosts
    async def _fetch_and_enrich(host: str, host_agents: list[AgentRecord]) -> None:
        # Use typed A2AAgentCard fetcher
        card = await fetch_agent_card(f"https://{host}")
        if card:
            for agent in host_agents:
                _apply_agent_card(agent, card)

        # If auth still not populated, try DNS-AID native .well-known/agent.json
        agents_missing_auth = [a for a in host_agents if not a.auth_type]
        if agents_missing_auth:
            auth_data = await _fetch_agent_json_auth(host)
            if auth_data:
                for agent in agents_missing_auth:
                    _apply_auth_from_metadata(agent, {"auth": auth_data})

    await asyncio.gather(
        *[_fetch_and_enrich(host, host_agents) for host, host_agents in hosts_to_agents.items()],
        return_exceptions=True,
    )


async def _fetch_agent_json_auth(host: str, timeout: float = 5.0) -> dict | None:
    """Fetch auth section from ``/.well-known/agent.json`` (DNS-AID native).

    Returns the ``auth`` dict if the document has ``aid_version`` (DNS-AID
    discriminator), *None* otherwise.  Does NOT parse the full document —
    only extracts the auth section to minimize coupling.
    """
    url = f"https://{host}/.well-known/agent.json"

    try:
        from dns_aid.utils.url_safety import UnsafeURLError, validate_fetch_url_async

        await validate_fetch_url_async(url)
    except UnsafeURLError:
        return None

    try:
        from dns_aid.utils.url_safety import ResponseTooLargeError, safe_fetch_bytes

        body = await safe_fetch_bytes(url, max_bytes=100_000, timeout=timeout)
        if body is None:
            return None
        data = json.loads(body)
        if not isinstance(data, dict):
            return None
        # Discriminator: DNS-AID native documents have aid_version
        if "aid_version" not in data:
            return None
        auth = data.get("auth")
        if isinstance(auth, dict) and auth.get("type", "none") != "none":
            logger.debug("Fetched auth from agent.json", host=host, auth_type=auth.get("type"))
            return auth
    except ResponseTooLargeError:
        logger.warning("agent.json response too large — skipping", host=host)
    except Exception as exc:
        logger.debug("agent.json auth fetch failed", host=host, error=type(exc).__name__)
    return None


@scoped_nameservers
async def discover_at_fqdn(
    fqdn: str, *, nameservers: str | Sequence[str] | None = None
) -> AgentRecord | None:
    """
    Discover agent at a specific FQDN.

    Accepts any of the three DNS-AID FQDN shapes (draft-02 flat,
    draft-02 walkable, or legacy -01) and resolves the agent at it.
    When the input doesn't carry a protocol (the two draft-02 shapes),
    the discoverer attempts mcp first, then a2a.

    Args:
        fqdn: Full DNS-AID record name. Examples:
            - ``"chat.example.com"`` (draft-02 flat)
            - ``"chat._agents.example.com"`` (draft-02 walkable)
            - ``"_chat._a2a._agents.example.com"`` (legacy -01)
        nameservers: Resolver override, as for :func:`discover`.

    Returns:
        AgentRecord if found, None otherwise.
    """
    from dns_aid.core.fqdn import parse_dnsaid_fqdn

    parsed = parse_dnsaid_fqdn(fqdn)
    if parsed is None or not parsed.name or not parsed.domain:
        logger.error("Invalid DNS-AID FQDN format", fqdn=fqdn)
        return None
    name, protocol_str, domain = parsed.name, parsed.protocol, parsed.domain

    # Legacy -01 carries the protocol in the FQDN; the two draft-02 shapes
    # don't. Either way _query_single_agent resolves the SVCB and reconciles
    # the record's true protocol from bap/alpn (see _reconcile_protocol), so
    # the probe below is only a placeholder used to shape the query.
    probe = Protocol.MCP
    if protocol_str:
        try:
            probe = Protocol(protocol_str)
        except ValueError:
            logger.error("Unknown protocol", protocol=protocol_str)
            return None
    agent = await _query_single_agent(domain, name, probe)
    if agent is not None:
        _stamp_discovered_at([agent])
    return agent


def _stamp_discovered_at(agents: list[AgentRecord]) -> None:
    """Record when discovery returned these agents (SDK freshness check)."""
    now = time.time()
    for agent in agents:
        agent.discovered_at = now


def _dns_name_eq(a: str, b: str) -> bool:
    """Compare two DNS names case-insensitively, ignoring a trailing dot."""
    return a.rstrip(".").lower() == b.rstrip(".").lower()


async def _verify_agent_signatures(
    agents: list[AgentRecord],
    domain: str,
) -> None:
    """
    Verify JWS signatures on every agent that carries one.

    There is deliberately no way to suppress this. A DNSSEC-validated record
    used to skip JWS on the grounds that the DNS chain was the stronger
    guarantee -- but that signal is the AD flag with no chain validation, and an
    attacker who can forge answers for an unsigned zone (the adversary the JWS
    fallback exists to stop) sets it at will. The parameter that carried the
    skip is gone rather than merely unused, so a future caller cannot reopen it.

    Args:
        agents: List of agents to verify (modified in place with verification status)
        domain: Domain to fetch JWKS from
    """
    agents_with_sig = [a for a in agents if a.sig]

    from dns_aid.core.jwks import SignatureStatus, verify_record_signature_detailed

    for _a in agents:
        if _a.signature_status is not None:
            continue
        if _a.sig is None:
            _a.signature_status = str(SignatureStatus.NOT_SIGNED)

    if not agents_with_sig:
        logger.debug("No agents with JWS signatures to verify")
        return

    logger.info(
        "Verifying JWS signatures",
        agents_count=len(agents_with_sig),
        domain=domain,
    )

    async def _verify_one(agent: AgentRecord) -> None:
        if agent.sig is None:
            return
        try:
            # Anchor the JWKS lookup to the record's own publishing zone, not
            # to the string the caller passed to discover(). Otherwise the same
            # record resolves to a different JWKS depending on the entry point
            # (querying the zone vs. querying the agent FQDN directly), and a
            # publisher would have to host the document at every name a
            # consumer might use.
            sig_zone = agent.domain or domain
            is_valid, payload, status = await verify_record_signature_detailed(sig_zone, agent.sig)

            # A valid signature alone is insufficient. The signed payload
            # binds to a specific (fqdn, target, port, alpn) tuple — we
            # MUST corroborate that the record we're about to trust is
            # the one those bytes describe. Without this check an attacker
            # who lifts a legit `sig` value can paste it onto a spoofed
            # SVCB pointing at their own host and the discoverer would
            # still stamp signature_verified=True.
            #
            # Publisher-side reference: core/publisher.py builds the
            # payload from name+domain (flat fqdn), endpoint (= target_host),
            # port, and protocol.value. Compare to the same fields here.
            # Compare on DNS-normalized values — hostnames are
            # case-insensitive and may carry a trailing dot, so a
            # legitimately-signed record must not be rejected over those
            # cosmetic differences.
            agent.signature_covers_params = False
            payload_matches = (
                is_valid
                and payload is not None
                and _dns_name_eq(payload.fqdn, agent.fqdn)
                and _dns_name_eq(payload.target, agent.target_host)
                and payload.port == agent.port
                and payload.alpn == agent.protocol.value
            )

            # The four fields above pin the endpoint. Everything else the record
            # carries -- cap, cap-sha256, policy, realm, well-known -- is covered
            # only by the svcb claim. Without it a genuine signature could be
            # replayed verbatim onto a record whose capability document had been
            # swapped, and still report verified.
            # Enforced for every record that carries the claim, catalog entries
            # included. Exempting CATALOG_ENDPOINT_SOURCES switched the binding
            # off in the one place JWS is the SOLE trust anchor: an off-domain
            # catalog could republish a publisher's signature verbatim with cap
            # and cap-sha256 swapped for its own, keep the endpoint tuple
            # identical, and be reported verified. The premise was wrong too --
            # those records carry cap_uri and cap_sha256 populated from the
            # catalog JSON, and _enrich_from_http_index rewrites a genuine DNS
            # record's endpoint_source, so a publisher shipping both signed SVCB
            # records and a .well-known index lost enforcement on both.
            #
            # A publisher whose catalog omits a param it signed now reads as
            # unbound. That is the publisher's inconsistency, and failing closed
            # is the right direction for a trust anchor.
            if payload_matches and payload is not None and payload.svcb is not None:
                from dns_aid.core.jwks import params_from_record, svcb_digest

                if not hmac.compare_digest(payload.svcb, svcb_digest(params_from_record(agent))):
                    logger.warning(
                        "signed parameter digest does not match the record",
                        agent=agent.name,
                        fqdn=agent.fqdn,
                    )
                    payload_matches = False
                else:
                    agent.signature_covers_params = True
            elif payload_matches and payload is not None and payload.svcb is None:
                # No claim in the payload, so the capability pointer on this
                # record is unattested. Say so in the status rather than only in
                # a log line: signature_verified stays True for compatibility,
                # but no surface should call this plainly "verified".
                status = SignatureStatus.VERIFIED_ENDPOINT_ONLY

            if status is SignatureStatus.NO_KEY:
                # No key document was reachable, so nothing was verified. This
                # is unknown, not forged: a CDN blip or DNS outage must not be
                # reported as a failed signature. require_signed still rejects
                # the record (it demands `is True`), so this stays fail-closed
                # while remaining honest about what was actually observed.
                agent.signature_verified = None
            elif is_valid and not payload_matches:
                # Cryptographically sound but describing a different record --
                # a lifted signature pasted onto a spoofed one.
                agent.signature_verified = False
                status = SignatureStatus.UNBOUND
            else:
                agent.signature_verified = payload_matches

            agent.signature_status = str(status)
            # Record when this assertion lapses. Verification is binary right
            # up to the moment it is not, so the remaining window is the only
            # warning a publisher gets before records start failing.
            if payload_matches and payload is not None:
                # Only for a signature that verified AND bound to this record.
                # Relaxing this to `payload is not None` did not achieve its aim
                # -- an EXPIRED verdict carries payload=None, so it still gets no
                # timestamp -- and the only branch it newly reached was UNBOUND,
                # where it stamped the publisher's genuine exp onto a record an
                # attacker had pasted the signature on. A consumer reading the
                # field without also checking signature_status would take an
                # attacker-chosen value.
                agent.signature_expires_at = payload.exp
            agent.signature_algorithm = (
                _extract_jws_algorithm(agent.sig) if payload_matches else None
            )

            if payload_matches:
                logger.info(
                    "JWS signature verified",
                    agent=agent.name,
                    fqdn=agent.fqdn,
                    algorithm=agent.signature_algorithm,
                )
            elif is_valid:
                logger.warning(
                    "JWS signature cryptographically valid but does not bind to record",
                    agent=agent.name,
                    fqdn=agent.fqdn,
                    payload_fqdn=getattr(payload, "fqdn", None),
                    payload_target=getattr(payload, "target", None),
                    payload_port=getattr(payload, "port", None),
                    payload_alpn=getattr(payload, "alpn", None),
                    record_target=agent.target_host,
                    record_port=agent.port,
                    record_alpn=agent.protocol.value,
                )
            else:
                logger.warning(
                    "JWS signature verification failed",
                    agent=agent.name,
                    fqdn=agent.fqdn,
                )
        except Exception as e:
            # Verification did not complete, so nothing was learned about the
            # signature. None (not False) keeps "unknown" distinct from
            # "rejected"; require_signed still drops the record.
            agent.signature_verified = None
            agent.signature_status = str(SignatureStatus.NO_KEY)
            agent.signature_algorithm = None
            logger.warning(
                "JWS verification error",
                agent=agent.name,
                error=str(e),
            )

    # Bounded and budgeted, the same treatment the DANE phase gets. This ran
    # strictly sequentially, so a zone publishing N signed agents against an
    # unreachable JWKS host paid the fetch timeout N times over -- six agents
    # already exceeded the MCP server's 120s per-call cap, and the caller lost
    # every result rather than just the signature column. The negative cache in
    # fetch_jwks removes most of that cost; this removes the rest, and keeps a
    # wide zone from opening one connection per agent at once.
    sem = asyncio.Semaphore(MAX_CONCURRENT_SIG_VERIFY)

    async def _bounded(agent: AgentRecord) -> None:
        async with sem:
            await _verify_one(agent)

    tasks = [asyncio.create_task(_bounded(a)) for a in agents_with_sig]
    try:
        done, pending = await asyncio.wait(tasks, timeout=SIG_VERIFY_BUDGET_SECONDS)
    except BaseException:
        # asyncio.wait does not cancel the awaitables it was given.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise

    for task in done:
        # .exception() re-raises CancelledError for a cancelled task, which would
        # escape this loop and abort discovery over a task we already gave up on.
        if task.cancelled():
            continue
        exc = task.exception()
        if exc is not None:
            logger.warning("signature verification task failed", error=str(exc))

    if pending:
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        # Stamped, not just logged. signature_status=None was indistinguishable
        # from "this record was never in scope for checking", so a caller who
        # asked for verification and received nothing had no per-record signal --
        # the MCP payload omits every signature field when status is None.
        for agent in agents_with_sig:
            if agent.signature_status is None:
                agent.signature_status = str(SignatureStatus.NOT_CHECKED)
        # signature_verified stays None: unknown, never a rejection, and
        # require_signed still drops them.
        logger.warning(
            "signature verification budget exhausted; remaining records unverified",
            checked=len(done),
            unchecked=len(pending),
            budget_seconds=SIG_VERIFY_BUDGET_SECONDS,
        )


def _extract_jws_algorithm(jws: str) -> str | None:
    """
    Decode the JWS protected header and return the ``alg`` claim.

    Returns ``None`` when the JWS is malformed or the header lacks an ``alg``. Used by
    the verification path to surface the algorithm onto the AgentRecord so trust filters
    can apply algorithm allow-lists without re-parsing the signature.
    """
    try:
        header_b64 = jws.split(".", 1)[0]
        padding = "=" * (-len(header_b64) % 4)
        header_bytes = base64.urlsafe_b64decode(header_b64 + padding)
        header = json.loads(header_bytes)
    except (ValueError, IndexError, json.JSONDecodeError):
        return None
    alg = header.get("alg")
    if alg is None:
        return None
    return str(alg)
