// Copyright 2024-2026 The DNS-AID Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Guarded HTTP fetches for descriptors (agent card, agent.json, JWKS).
 * Mirrors dns-aid-core utils/url_safety.validate_fetch_url + safe_fetch_bytes.
 *
 * Discovery fetches URLs built from someone else's DNS, with enrichment on by
 * default, so each fetch:
 *  - refuses redirects (a public host must not bounce us to an internal one),
 *  - checks the URL with a guard first (https only, no private addresses),
 *  - streams the body and stops at a byte cap instead of reading it all.
 */

/** Decides whether a URL may be fetched. Return false (or throw) to refuse. */
export type UrlGuard = (url: URL) => boolean | Promise<boolean>;

/**
 * Portable default: https only, and no IP literal in a private, loopback,
 * link-local, CGNAT, multicast or reserved range. It cannot resolve hostnames
 * (browsers and edge runtimes have no DNS API), so a public name that resolves
 * to an internal address gets through; `@dns-aid/core/node` adds that check.
 */
export const defaultUrlGuard: UrlGuard = (url) => {
  if (url.protocol !== "https:") return false;
  if (url.username || url.password) return false;
  const host = url.hostname.replace(/^\[|\]$/g, "");
  return !isIpLiteral(host) || !isPrivateAddress(host);
};

export function isIpLiteral(host: string): boolean {
  return IPV4_RE.test(host) || host.includes(":");
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function parseIpv4(ip: string): number[] | null {
  const m = IPV4_RE.exec(ip);
  if (!m) return null;
  const o = m.slice(1, 5).map(Number);
  return o.every((x) => x <= 255) ? o : null;
}

/**
 * Parse an IPv6 literal into 16 bytes, or null. Accepts every textual form
 * the WHATWG URL parser can hand back, plus a dotted-quad tail, so
 * `::ffff:127.0.0.1` and its normalized `::ffff:7f00:1` give the same bytes.
 */
export function parseIpv6(ip: string): Uint8Array | null {
  let s = ip.toLowerCase();
  const zone = s.indexOf("%");
  if (zone >= 0) s = s.slice(0, zone);
  const groups: number[] = [];
  const tail = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (tail) {
    const v4 = parseIpv4(tail[1]!);
    if (!v4) return null;
    s = s.slice(0, -tail[1]!.length) + `${((v4[0]! << 8) | v4[1]!).toString(16)}:${((v4[2]! << 8) | v4[3]!).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    for (const g of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = parse(halves[0]!);
  const rest = halves.length === 2 ? parse(halves[1]!) : [];
  if (!head || !rest) return null;
  if (halves.length === 2) {
    const fill = 8 - head.length - rest.length;
    if (fill < 1) return null;
    groups.push(...head, ...new Array<number>(fill).fill(0), ...rest);
  } else {
    if (head.length !== 8) return null;
    groups.push(...head);
  }
  const bytes = new Uint8Array(16);
  groups.forEach((g, i) => {
    bytes[2 * i] = g >> 8;
    bytes[2 * i + 1] = g & 0xff;
  });
  return bytes;
}

function isPrivateV4(o: readonly number[]): boolean {
  const [a, b, c] = [o[0]!, o[1]!, o[2]!];
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || // CGNAT
    (a === 169 && b === 254) || // link-local, incl. 169.254.169.254
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) || // IETF protocol assignments, TEST-NET-1
    (a === 192 && b === 88 && c === 99) || // 6to4 relay anycast: the far side is unconstrained
    (a === 198 && (b === 18 || b === 19)) || // benchmarking
    (a === 198 && b === 51 && c === 100) || // TEST-NET-2
    (a === 203 && b === 0 && c === 113) // TEST-NET-3
  );
}

const startsWith = (b: Uint8Array, prefix: number[]): boolean => prefix.every((x, i) => b[i] === x);
const zeroRange = (b: Uint8Array, from: number, to: number): boolean => b.subarray(from, to).every((x) => x === 0);

/**
 * The IPv4 address an IPv6 address actually reaches, when it embeds one:
 * mapped (::ffff:0:0/96), IPv4-compatible (::/96), NAT64 (64:ff9b::/96 and
 * 64:ff9b:1::/48, RFC 6052 §2.2 offsets) and 6to4 (2002::/16). Same set as
 * dns-aid-core utils/url_safety._unwrap_embedded_v4.
 */
function embeddedV4(b: Uint8Array): number[] | null {
  const low = [b[12]!, b[13]!, b[14]!, b[15]!];
  if (zeroRange(b, 0, 10) && b[10] === 0xff && b[11] === 0xff) return low;
  if (zeroRange(b, 0, 12)) return low.some((x) => x !== 0) ? low : null;
  if (startsWith(b, [0x00, 0x64, 0xff, 0x9b]) && zeroRange(b, 4, 12)) return low;
  if (startsWith(b, [0x00, 0x64, 0xff, 0x9b, 0x00, 0x01])) return [b[6]!, b[7]!, b[9]!, b[10]!];
  if (b[0] === 0x20 && b[1] === 0x02) return [b[2]!, b[3]!, b[4]!, b[5]!];
  return null;
}

function isPrivateV6(b: Uint8Array): boolean {
  if (zeroRange(b, 0, 16)) return true; // ::
  if (zeroRange(b, 0, 15) && b[15] === 1) return true; // ::1
  const v4 = embeddedV4(b);
  if (v4) return isPrivateV4(v4);
  if ((b[0]! & 0xe0) !== 0x20) return true; // only 2000::/3 is global unicast
  if (startsWith(b, [0x20, 0x01, 0x0d, 0xb8])) return true; // documentation
  if (b[0] === 0x20 && b[1] === 0x01 && b[2]! < 0x02) return true; // 2001::/23 IETF special-purpose, incl. Teredo
  return false;
}

/**
 * True for addresses a remote-controlled URL must not reach. Anything that
 * doesn't parse as an IP address counts as private, so a malformed literal
 * fails closed.
 */
export function isPrivateAddress(ip: string): boolean {
  const host = ip.replace(/^\[|\]$/g, "");
  const v4 = parseIpv4(host);
  if (v4) return isPrivateV4(v4);
  if (IPV4_RE.test(host)) return true;
  const v6 = parseIpv6(host);
  return v6 === null || isPrivateV6(v6);
}

export interface SafeFetchOptions {
  fetchImpl: typeof fetch;
  timeoutMs: number;
  maxBytes: number;
  urlGuard?: UrlGuard;
}

/** GET a JSON document, or null on any refusal, error, redirect, oversize or non-JSON body. */
export async function safeFetchJson(url: string, opts: SafeFetchOptions): Promise<unknown | null> {
  const body = await safeFetchBytes(url, opts);
  if (body === null) return null;
  try {
    return JSON.parse(new TextDecoder().decode(body));
  } catch {
    return null;
  }
}

/** GET raw bytes, or null on any refusal, error, redirect or oversize body. */
export async function safeFetchBytes(url: string, opts: SafeFetchOptions): Promise<Uint8Array | null> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  try {
    if (!(await (opts.urlGuard ?? defaultUrlGuard)(parsed))) return null;
  } catch {
    return null;
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs);
  try {
    const res = await opts.fetchImpl(parsed.toString(), {
      signal: ctrl.signal,
      redirect: "manual",
      headers: { accept: "application/json" },
    });
    // "manual" yields a 3xx (Node, Deno) or an opaque redirect (browsers).
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400) || !res.ok) return null;
    const declared = Number(res.headers.get("content-length") ?? "");
    if (Number.isFinite(declared) && declared > opts.maxBytes) return null;
    const body = await readCapped(res, opts.maxBytes);
    if (body === null) ctrl.abort();
    return body;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function readCapped(res: Response, maxBytes: number): Promise<Uint8Array | null> {
  if (!res.body) {
    const buf = new Uint8Array(await res.arrayBuffer());
    return buf.length > maxBytes ? null : buf;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}
