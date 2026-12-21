// Copyright 2024-2026 The DNS-AID Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Node entry (`@dns-aid/core/node`): classic DNS transport plus a URL guard
 * that resolves hostnames, so a public name pointing at an internal address
 * (169.254.169.254, 10/8, ...) can't be used to make discovery fetch it.
 *
 * The guard alone can't stop DNS rebinding: it resolves the name, then the
 * fetch resolves it again, and a hostile authoritative server with a short
 * TTL can answer differently the second time. So the default fetch here
 * (`pinnedFetch`) checks the addresses inside the connection's own lookup:
 * the address it connects to is the address it checked. Python does the same
 * in utils/url_safety.safe_fetch_bytes.
 */
import { lookup } from "node:dns/promises";
import https from "node:https";
import type { LookupFunction } from "node:net";
import { Readable } from "node:stream";
import { discover as coreDiscover, type DiscovererDeps } from "./discover.js";
import { defaultUrlGuard, isIpLiteral, isPrivateAddress, type UrlGuard } from "./fetch.js";
import { Do53Transport } from "./transport/do53.js";
import type { DiscoverOptions, DiscoveryResult } from "./types.js";

export { Do53Transport, type Do53Options } from "./transport/do53.js";

/** defaultUrlGuard, plus: every address the hostname resolves to must be public. */
export const nodeUrlGuard: UrlGuard = async (url) => {
  // defaultUrlGuard already classifies IP literals, including mapped,
  // IPv4-compatible, NAT64 and 6to4 forms.
  if (!(await defaultUrlGuard(url))) return false;
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIpLiteral(host)) return true;
  const addrs = await lookup(host, { all: true, verbatim: true });
  return addrs.length > 0 && addrs.every((a) => !isPrivateAddress(a.address));
};

/** Error code on a connection refused because the name resolved to a non-public address. */
export const BLOCKED_ADDRESS_CODE = "EDNSAID_BLOCKED_ADDRESS";

/**
 * A `net` lookup that resolves, refuses the connection if any address is
 * non-public, and hands back only addresses it checked.
 */
export const vettedLookup: LookupFunction = (hostname, options, callback) => {
  lookup(hostname, { all: true, verbatim: true }).then(
    (addrs) => {
      if (addrs.length === 0 || addrs.some((a) => isPrivateAddress(a.address))) {
        const err = Object.assign(new Error(`refusing ${hostname}: resolves to a non-public address`), {
          code: BLOCKED_ADDRESS_CODE,
        });
        callback(err, "", 4);
        return;
      }
      if (options.all) callback(null, addrs);
      else callback(null, addrs[0]!.address, addrs[0]!.family);
    },
    (err: NodeJS.ErrnoException) => callback(err, "", 4),
  );
};

/**
 * A minimal `fetch` for descriptor GETs over node:https whose connection uses
 * vettedLookup. It never follows redirects (a 3xx comes back as-is), which is
 * what safeFetchJson expects. IP-literal hosts skip the lookup; the URL guard
 * has already checked those.
 */
export const pinnedFetch = ((input: string | URL | Request, init: RequestInit = {}): Promise<Response> =>
  new Promise<Response>((resolve, reject) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    if (url.protocol !== "https:") {
      reject(new TypeError(`pinnedFetch: https only, got ${url.protocol}`));
      return;
    }
    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((v, k) => {
      headers[k] = v;
    });
    const req = https.request(
      url,
      { method: init.method ?? "GET", headers, lookup: vettedLookup, ...(init.signal ? { signal: init.signal } : {}) },
      (res) => {
        const status = res.statusCode ?? 0;
        const out = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          if (Array.isArray(v)) v.forEach((x) => out.append(k, x));
          else out.set(k, String(v));
        }
        if (status < 200 || status > 599) {
          res.destroy();
          reject(new TypeError(`pinnedFetch: unexpected status ${status}`));
          return;
        }
        const nullBody = status === 204 || status === 205 || status === 304;
        if (nullBody) res.resume();
        const body = nullBody ? null : (Readable.toWeb(res) as unknown as ReadableStream<Uint8Array>);
        resolve(new Response(body, { status, headers: out }));
      },
    );
    req.on("error", reject);
    req.end();
  })) as typeof fetch;

/**
 * discover() with Node defaults: Do53Transport (system resolvers),
 * nodeUrlGuard and pinnedFetch. Anything in `deps` overrides them. A custom
 * `fetch` (in `deps` or `opts`) keeps the URL guard but loses the pinning,
 * so rebinding protection is then best-effort.
 */
export function discover(
  domain: string,
  opts: DiscoverOptions = {},
  deps: Partial<DiscovererDeps> = {},
): Promise<DiscoveryResult> {
  return coreDiscover(
    { transport: new Do53Transport(), urlGuard: nodeUrlGuard, fetch: pinnedFetch, ...deps },
    domain,
    opts,
  );
}
