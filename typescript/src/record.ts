// Copyright 2024-2026 The DNS-AID Authors
// SPDX-License-Identifier: Apache-2.0

/** Build an AgentRecord from decoded SVCB rdata (+ optional TXT strings). */
import { sanitizeCapabilities } from "./capabilities.js";
import { isProtocol, primaryFqdn } from "./names.js";
import { DNS_AID_KEYS, extractDnsAidParams } from "./svcb/params.js";
import { decodeAlpn, decodeIpv4Hints, decodeIpv6Hints, decodeMandatory, decodePort, decodeText, type SvcbRdata } from "./svcb/wire.js";
import type { AgentRecord, DnsAidParams, Protocol } from "./types.js";

/** `bap` grammar from dns-aid-core core/bap.py. Legacy comma-lists collapse to the first token. */
const BAP_RE = /^[a-z][a-z0-9]*(=[A-Za-z0-9][A-Za-z0-9._-]{0,63})?$/;
export function normalizeBap(raw: string | undefined): string | null {
  if (!raw) return null;
  const first = raw.trim().split(",")[0]!.trim();
  if (first.length > 128 || !BAP_RE.test(first)) return null;
  return first;
}
export function bapProtocol(bap: string | null): string | null {
  return bap ? bap.split("=")[0]! : null;
}

const WK_SEGMENT = /^[A-Za-z0-9._-]+$/;

// LDH plus underscore: legacy -01 owners (`_chat._mcp._agents.example.com`)
// carry underscores, and a ServiceMode "." target stands for that owner.
// Underscore can't change how a URL parses; the characters that can
// (`: / ? # @ [ ] \ %`, space, escapes) are all outside this class.
const HOST_LABEL = /^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/;

/**
 * True for a host name made of LDH labels (RFC 1123 §2.1, plus underscore),
 * at most 253 characters. A TargetName goes straight into
 * `https://{target}:{port}`, so anything else is refused: `evil:8443/p?`
 * would otherwise override the record's own port and path, and a bracketed
 * label would smuggle in an IP literal.
 */
export function isLdhHostname(name: string): boolean {
  const n = name.replace(/\.$/, "");
  return n.length > 0 && n.length <= 253 && n.split(".").every((l) => HOST_LABEL.test(l));
}

/** The protocol one SVCB rdata names itself (bap, then alpn), or null. */
export function rdataProtocol(rdata: SvcbRdata): Protocol | null {
  const bapBytes = rdata.params.get(DNS_AID_KEYS.bap);
  const fromBap = bapProtocol(normalizeBap(bapBytes ? decodeText(bapBytes) : undefined));
  if (fromBap && isProtocol(fromBap)) return fromBap;
  const alpn = rdata.params.has(1) ? decodeAlpn(rdata.params.get(1)!) : [];
  return alpn.find(isProtocol) ?? null;
}

/**
 * Same rules as Python's validate_well_known_path: 1..128 chars, no URL
 * control characters, and either one RFC 8615 segment or an absolute path
 * whose segments are all non-empty, not "." / "..", and of that same class.
 */
export function isValidWellKnownPath(v: string): boolean {
  if (!v || v.length > 128 || /[?#\\%\s]/.test(v)) return false;
  const segs = v.startsWith("/") ? v.slice(1).split("/") : [v];
  return segs.length > 0 && segs.every((seg) => WK_SEGMENT.test(seg) && seg !== "." && seg !== "..");
}

/** well-known: bare filename -> /.well-known/{v}; leading slash -> literal path. */
export function wellKnownUrl(target: string, v: string): string | null {
  if (!isValidWellKnownPath(v)) return null;
  return v.startsWith("/") ? `https://${target}${v}` : `https://${target}/.well-known/${v}`;
}

/**
 * Suffixes in a raw `well-known` value (key65409). Accepts the plain UTF-8
 * string DNS-AID publishes and the draft-mk-dnsop-svcb-well-known-01 list of
 * 2-octet-length-prefixed entries; the value is read as wk-01 only when the
 * prefixes walk it exactly (Python core/well_known.decode_well_known).
 */
export function decodeWellKnown(v: Uint8Array): string[] {
  const td = new TextDecoder("utf-8", { fatal: true });
  const entries: Uint8Array[] = [];
  let pos = 0;
  let walks = v.length > 0;
  while (walks && pos < v.length) {
    if (pos + 2 > v.length) { walks = false; break; }
    const len = (v[pos]! << 8) | v[pos + 1]!;
    pos += 2;
    if (len === 0 || pos + len > v.length) { walks = false; break; }
    entries.push(v.subarray(pos, pos + len));
    pos += len;
  }
  try {
    return (walks ? entries : [v]).map((e) => td.decode(e));
  } catch {
    return [];
  }
}

/**
 * RFC 9460 §8 keys this client implements: a record that mandates any other
 * is skipped. connect-class, connect-meta and enroll-uri are carried on the
 * record but nothing here acts on them, so a record that mandates them is not
 * one this client can honour.
 */
const SUPPORTED_MANDATORY = new Set<number>([
  1, 2, 3, 4, 6,
  DNS_AID_KEYS.cap,
  DNS_AID_KEYS["cap-sha256"],
  DNS_AID_KEYS.bap,
  DNS_AID_KEYS.policy,
  DNS_AID_KEYS.realm,
  DNS_AID_KEYS.sig,
  DNS_AID_KEYS["well-known"],
]);

/**
 * RFC 9460 §8: the mandatory list must be strictly increasing (so no
 * duplicates), must not name key 0 itself, every listed key must be present
 * in the record, and every one must be a key this client implements.
 */
export function mandatoryIsSatisfied(rdata: SvcbRdata): boolean {
  const raw = rdata.params.get(0);
  if (!raw) return true;
  const keys = decodeMandatory(raw);
  return keys.every(
    (k, i) => k !== 0 && (i === 0 || k > keys[i - 1]!) && rdata.params.has(k) && SUPPORTED_MANDATORY.has(k),
  );
}

export interface BuildRecordInput {
  name: string;
  domain: string;
  rdata: SvcbRdata;
  ttl: number;
  /** Protocol hint from the index or caller; used when alpn/bap are ambiguous. */
  protocolHint?: Protocol;
  txtStrings?: readonly string[];
  dnssecValidated?: boolean;
  legacyResolved?: boolean;
  /** Owner name of the RRset the rdata came from (alias target / legacy owner). */
  owner?: string;
}

export function svcbParamsAsText(rdata: SvcbRdata): Map<number, string> {
  const m = new Map<number, string>();
  for (const [k, v] of rdata.params) {
    if (k === 1) m.set(k, decodeAlpn(v).join(","));
    else if (k === 3) m.set(k, String(decodePort(v)));
    else if (k === 4) m.set(k, decodeIpv4Hints(v).join(","));
    else if (k === 6) m.set(k, decodeIpv6Hints(v).join(","));
    else if (k === 0 || k === 2 || k === 5) continue;
    else m.set(k, decodeText(v));
  }
  return m;
}

export function buildAgentRecord(input: BuildRecordInput): AgentRecord | null {
  const { rdata } = input;
  if (rdata.priority === 0) return null; // AliasMode must be followed by the caller
  if (!mandatoryIsSatisfied(rdata)) return null; // RFC 9460 §8: MUST ignore the RR
  const text = svcbParamsAsText(rdata);
  const p: DnsAidParams = extractDnsAidParams(text);
  const alpn = rdata.params.has(1) ? decodeAlpn(rdata.params.get(1)!) : [];
  const port = rdata.params.has(3) ? decodePort(rdata.params.get(3)!) : 443;
  // RFC 9460 §2.5.2: TargetName "." is the owner of the RRset, which is the
  // alias target or the legacy name when one was followed, not always the
  // primary name (Python #330/#336).
  const target = rdata.target || (input.owner ?? primaryFqdn(input.name, input.domain)).replace(/\.$/, "");
  if (!isLdhHostname(target)) return null;

  const bap = normalizeBap(p.bap);
  const fromBap = bapProtocol(bap);
  const fromAlpn = alpn.find(isProtocol);
  const proto = (fromBap && isProtocol(fromBap) ? fromBap : fromAlpn) ?? input.protocolHint;
  if (!proto) return null;

  let capabilities: string[] = [];
  let capability_source: AgentRecord["capability_source"] = null;
  for (const s of input.txtStrings ?? []) {
    if (s.startsWith("capabilities=")) {
      capabilities = sanitizeCapabilities(s.slice("capabilities=".length).split(","));
      capability_source = capabilities.length ? "txt_fallback" : null;
    }
  }
  const version = (input.txtStrings ?? []).find((s) => s.startsWith("version="))?.slice(8) ?? "1.0.0";
  const description = (input.txtStrings ?? []).find((s) => s.startsWith("description="))?.slice(12) ?? null;

  const ipv4 = rdata.params.has(4) ? decodeIpv4Hints(rdata.params.get(4)!)[0] ?? null : null;
  const ipv6 = rdata.params.has(6) ? decodeIpv6Hints(rdata.params.get(6)!)[0] ?? null : null;
  // Decode from the raw bytes (both wire formats) and keep the first valid
  // suffix; an invalid value is dropped, so it is neither fetched nor
  // covered by the svcb digest (Python _well_known_from_rdata).
  const wkBytes = rdata.params.get(DNS_AID_KEYS["well-known"]);
  const wkRaw = wkBytes ? (decodeWellKnown(wkBytes).find(isValidWellKnownPath) ?? null) : null;
  const wk = wkRaw ? wellKnownUrl(target, wkRaw) : null;

  return {
    name: input.name,
    domain: input.domain,
    protocol: proto,
    target_host: target,
    port,
    ipv4_hint: ipv4,
    ipv6_hint: ipv6,
    alpn,
    capabilities,
    version,
    description,
    cap_uri: p.cap ?? null,
    cap_sha256: p["cap-sha256"] ?? null,
    cap_sha256_verified: false,
    well_known_path: wkRaw,
    well_known_url: wk,
    bap,
    policy_uri: p.policy ?? null,
    realm: p.realm ?? null,
    connect_class: p["connect-class"] ?? null,
    connect_meta: p["connect-meta"] ?? null,
    enroll_uri: p["enroll-uri"] ?? null,
    sig: p.sig ?? null,
    capability_source,
    ttl: input.ttl,
    endpoint_override: null,
    endpoint_source: "dns_svcb",
    auth_type: null,
    dnssec_validated: input.dnssecValidated ?? false,
    legacy_resolved: input.legacyResolved ?? false,
    signature_verified: null,
    signature_status: p.sig ? "not_checked" : "not_signed",
    signature_expires_at: null,
    fqdn: primaryFqdn(input.name, input.domain),
    endpoint_url: `https://${target}:${port}`,
  };
}
