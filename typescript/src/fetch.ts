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

/** True for addresses a remote-controlled URL must not reach. */
export function isPrivateAddress(ip: string): boolean {
  const v4 = IPV4_RE.exec(ip);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || // CGNAT
      (a === 169 && b === 254) || // link-local, incl. 169.254.169.254
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19))
    );
  }
  const v6 = ip.toLowerCase();
  if (v6 === "::" || v6 === "::1") return true;
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(v6);
  if (mapped) return isPrivateAddress(mapped[1]!);
  return /^(fc|fd|fe[89ab]|ff)/.test(v6); // ULA, link-local, multicast
}

export interface SafeFetchOptions {
  fetchImpl: typeof fetch;
  timeoutMs: number;
  maxBytes: number;
  urlGuard?: UrlGuard;
}

/** GET a JSON document, or null on any refusal, error, redirect or oversize body. */
export async function safeFetchJson(url: string, opts: SafeFetchOptions): Promise<unknown | null> {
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
    if (body === null) {
      ctrl.abort();
      return null;
    }
    return JSON.parse(new TextDecoder().decode(body));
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
