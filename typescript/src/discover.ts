// Copyright 2024-2026 The DNS-AID Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * discover(): index walk -> per-agent SVCB (+TXT) -> AgentRecord[]
 * Mirrors dns-aid-core core/discoverer.py discover()/_discover_agents_in_zone.
 */
import type { UrlGuard } from "./fetch.js";
import { applyCapabilityDescriptor } from "./capabilities.js";
import { enrichFromAgentCard } from "./card.js";
import { indexFqdn, legacyFqdn, normalizeDomain, parseIndex, primaryFqdn, type IndexEntry } from "./names.js";
import { buildAgentRecord, isLdhHostname, rdataProtocol } from "./record.js";
import { defaultJwksFetcher, verifyRecordSignature, type JwksFetcher } from "./sig.js";
import { decodeSvcbRdata, type SvcbRdata } from "./svcb/wire.js";
import { decodeTxtRdata, RRTYPE, type DnsResponse, type DnsTransport } from "./transport/types.js";
import { DnssecError, type AgentRecord, type DiscoverOptions, type DiscoveryResult, type Protocol } from "./types.js";

/** Names probed when a zone has no `_index._agents` TXT (same list as Python). */
export const PROBE_NAMES = ["chat", "assistant", "network", "data-cleaner", "index", "multiagent", "api", "help", "support", "agent"];
const PROBE_PROTOCOLS: Protocol[] = ["mcp", "a2a"];
const CONCURRENCY = 20;

export interface DiscovererDeps {
  transport: DnsTransport;
  fetch?: typeof fetch;
  jwks?: JwksFetcher;
  /**
   * Checks every descriptor URL (agent card, JWKS) before it is fetched.
   * Default: https only, no private/loopback/link-local IP literals. The
   * `@dns-aid/core/node` entry also resolves hostnames and blocks private
   * addresses (nodeUrlGuard).
   */
  urlGuard?: UrlGuard;
}

async function querySvcb(
  t: DnsTransport,
  fqdn: string,
): Promise<{ rrs: SvcbRdata[]; ttl: number; res: DnsResponse; owner: string } | null> {
  let res = await t.query(fqdn, RRTYPE.SVCB);
  if (res.rcode === "NXDOMAIN") return null;
  if (res.answers.length === 0) {
    // Some providers only serve type 65; dns-aid-core retries as HTTPS.
    res = await t.query(fqdn, RRTYPE.HTTPS);
  }
  const rrs: SvcbRdata[] = [];
  let ttl = 0;
  // The RRset's owner: the queried name, or the CNAME target the resolver
  // chased to (the name the SVCB answer RRs carry).
  let owner = fqdn.replace(/\.$/, "");
  for (const a of res.answers) {
    if (a.type !== RRTYPE.SVCB && a.type !== RRTYPE.HTTPS) continue;
    try {
      rrs.push(decodeSvcbRdata(a.rdata));
      ttl = ttl ? Math.min(ttl, a.ttl) : a.ttl;
      if (a.name) owner = a.name.replace(/\.$/, "");
    } catch {
      /* skip malformed */
    }
  }
  return rrs.length ? { rrs, ttl, res, owner } : null;
}

async function queryTxt(t: DnsTransport, fqdn: string): Promise<string[]> {
  try {
    const res = await t.query(fqdn, RRTYPE.TXT);
    return res.answers.filter((a) => a.type === RRTYPE.TXT).flatMap((a) => decodeTxtRdata(a.rdata));
  } catch {
    return [];
  }
}

/**
 * Which ServiceMode rdatas at one owner become records (Python
 * _select_service_rdatas). Candidates go in SvcPriority order; a record that
 * names no protocol we model (e.g. alpn=h2, no bap) only stands in for the
 * hint when no record names the hint itself.
 *
 * - allProtocols: the lowest-priority record per protocol.
 * - otherwise: the lowest-priority record for `protocol`, else an unnamed
 *   one, else the lowest-priority record overall (the caller's protocol
 *   filter then drops it if it names another protocol).
 */
export function selectServiceRdatas(rrs: SvcbRdata[], protocol: Protocol | undefined, allProtocols: boolean): SvcbRdata[] {
  const ordered = rrs.filter((r) => r.priority > 0).sort((a, b) => a.priority - b.priority);
  const named = ordered.map((r) => ({ r, proto: rdataProtocol(r) }));
  const unnamed = named.filter((x) => x.proto === null).map((x) => x.r);
  if (!allProtocols) {
    const hit = named.find((x) => x.proto === protocol);
    if (hit) return [hit.r];
    return unnamed.length ? [unnamed[0]!] : ordered.slice(0, 1);
  }
  const seen = new Set<Protocol>();
  const picked: SvcbRdata[] = [];
  for (const { r, proto } of named) {
    if (proto !== null && !seen.has(proto)) {
      seen.add(proto);
      picked.push(r);
    }
  }
  if (unnamed.length && (protocol === undefined || !seen.has(protocol))) picked.push(unnamed[0]!);
  return picked.sort((a, b) => a.priority - b.priority);
}

/** Resolve one agent at its primary owner (following one AliasMode hop), else legacy. */
async function resolveAgent(
  deps: DiscovererDeps,
  name: string,
  domain: string,
  protocolHint: Protocol | undefined,
  allowLegacy: boolean,
  allProtocols: boolean,
): Promise<AgentRecord[]> {
  const t = deps.transport;
  let fqdn = primaryFqdn(name, domain);
  let legacy = false;
  let got = await querySvcb(t, fqdn);
  if (!got && allowLegacy && protocolHint) {
    fqdn = legacyFqdn(name, protocolHint, domain);
    got = await querySvcb(t, fqdn);
    legacy = got !== null;
  }
  if (!got) return [];

  let { rrs, ttl, owner } = got;
  let ad = got.res.ad;
  // RFC 9460 §2.4.2: an AliasMode record makes the ServiceMode records beside
  // it ignored; follow the (first) alias once instead (Python #327).
  const alias = rrs.find((r) => r.priority === 0);
  if (alias) {
    // §2.5.1: an AliasMode TargetName of "." means the service is unavailable.
    if (!alias.target || !isLdhHostname(alias.target)) return [];
    const followed = await querySvcb(t, alias.target);
    if (!followed) return [];
    rrs = followed.rrs.filter((r) => r.priority > 0);
    ttl = Math.min(ttl || followed.ttl, followed.ttl);
    owner = followed.owner;
    // Both answers must validate: a signed alias pointing at an unsigned
    // target is not DNSSEC-validated (it would otherwise pass requireDnssec).
    ad = ad && followed.res.ad;
  }
  const txt = await queryTxt(t, fqdn);
  const out: AgentRecord[] = [];
  for (const r of selectServiceRdatas(rrs, protocolHint, allProtocols)) {
    // One malformed rdata (e.g. a port that is not 2 bytes) drops that record only.
    let rec: AgentRecord | null;
    try {
      rec = buildAgentRecord({ name, domain, rdata: r, ttl, txtStrings: txt, dnssecValidated: ad, legacyResolved: legacy, owner, ...(protocolHint ? { protocolHint } : {}) });
    } catch {
      continue;
    }
    // The record's own bap/alpn decides its protocol; the hint only fills in
    // when the record names none (Python _reconcile_protocol). A record whose
    // protocol differs from the index entry is relabelled, not dropped.
    if (rec) out.push(rec);
  }
  return out;
}

/** resolveAgent, but a transport error or timeout drops only this agent (Python gathers with return_exceptions). */
async function resolveAgentSafe(...args: Parameters<typeof resolveAgent>): Promise<AgentRecord[]> {
  try {
    return await resolveAgent(...args);
  } catch {
    return [];
  }
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (x: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      for (;;) {
        const idx = i++;
        if (idx >= items.length) return;
        out[idx] = await fn(items[idx]!);
      }
    }),
  );
  return out;
}

export async function discover(deps: DiscovererDeps, domainIn: string, opts: DiscoverOptions = {}): Promise<DiscoveryResult> {
  const started = performance.now();
  const domain = normalizeDomain(domainIn);
  const fetchImpl = opts.fetch ?? deps.fetch ?? fetch;
  const allowLegacy = opts.allowLegacy ?? false;
  const t = deps.transport;

  let entries: IndexEntry[];
  let query: string;
  if (opts.name && opts.protocol) {
    entries = [{ name: opts.name, protocol: opts.protocol }];
    query = primaryFqdn(opts.name, domain);
  } else {
    query = opts.protocol ? `_index._${opts.protocol}._agents.${domain}` : indexFqdn(domain);
    const idx = parseIndex(await queryTxt(t, indexFqdn(domain)));
    if (idx) {
      entries = idx.filter((e) => !opts.protocol || e.protocol === opts.protocol);
    } else {
      entries = PROBE_NAMES.flatMap((n) => PROBE_PROTOCOLS.filter((p) => !opts.protocol || p === opts.protocol).map((p) => ({ name: n, protocol: p })));
    }
  }

  // Dedupe by (name, protocol); one DNS resolution per distinct name.
  const byName = new Map<string, Set<Protocol>>();
  for (const e of entries) byName.set(e.name, (byName.get(e.name) ?? new Set()).add(e.protocol));

  const nested = await mapLimit([...byName.entries()], CONCURRENCY, ([name, protos]) => {
    // Placeholder protocol for a record with no usable bap/alpn (e.g. alpn=h2):
    // the caller's filter, else the first protocol the index/probe listed.
    const hint = opts.protocol ?? [...protos][0];
    return resolveAgentSafe(deps, name, domain, hint, allowLegacy, !opts.protocol);
  });

  let agents = nested.flat();
  if (opts.protocol) agents = agents.filter((a) => a.protocol === opts.protocol);
  const seen = new Set<string>();
  agents = agents.filter((a) => {
    const k = `${a.fqdn.toLowerCase()}|${a.protocol}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  if (opts.name && !opts.protocol) agents = agents.filter((a) => a.name.toLowerCase() === opts.name!.toLowerCase());

  if (opts.requireDnssec) {
    const failed = agents.filter((a) => !a.dnssec_validated).map((a) => a.fqdn);
    if (failed.length) throw new DnssecError(failed);
  }

  if (opts.enrichEndpoints ?? true) {
    const timeout = opts.httpTimeoutMs ?? 10_000;
    // Descriptor tier first (cap, then well-known). A cap-sha256 mismatch
    // refuses the record (draft-02 §6.1); any other failure keeps it.
    const described = await mapLimit(agents, CONCURRENCY, (a) =>
      applyCapabilityDescriptor(a, fetchImpl, timeout, deps.urlGuard).catch(() => a),
    );
    agents = described.filter((a): a is AgentRecord => a !== null);
    // Agent card enrichment is best-effort: a failure keeps the record.
    agents = await mapLimit(agents, CONCURRENCY, (a) =>
      enrichFromAgentCard(a, fetchImpl, timeout, deps.urlGuard).catch(() => a),
    );
  }

  if (opts.verifySignatures) {
    const jwks = deps.jwks ?? defaultJwksFetcher(fetchImpl, opts.httpTimeoutMs ?? 10_000, deps.urlGuard);
    agents = await mapLimit(agents, CONCURRENCY, async (a) => {
      // A verifier error fails closed for this agent only.
      const r = await verifyRecordSignature(a, jwks).catch(() => ({
        status: "invalid" as const,
        verified: false,
        expires_at: null,
      }));
      return { ...a, signature_verified: r.verified, signature_status: r.status, signature_expires_at: r.expires_at };
    });
  }

  return {
    query,
    domain,
    agents,
    dnssec_validated: agents.length > 0 && agents.every((a) => a.dnssec_validated),
    cached: false,
    query_time_ms: Math.round(performance.now() - started),
    count: agents.length,
  };
}
