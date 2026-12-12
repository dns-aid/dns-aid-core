// Copyright 2024-2026 The DNS-AID Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * `sig` SvcParam: compact JWS (ES256 only) over a canonical JSON payload
 * binding the record to {fqdn,target,port,alpn,iat,exp[,svcb]}.
 * Mirrors dns-aid-core core/jwks.py. Uses `jose` so it runs on WebCrypto
 * everywhere (Node >= 20, browsers, Workers, Deno, Bun).
 */
import { safeFetchJson, type UrlGuard } from "./fetch.js";
import { compactVerify, importJWK, type JWK } from "jose";
import { DNS_AID_KEY_NAMES } from "./svcb/params.js";
import type { AgentRecord, SignatureStatus } from "./types.js";

export const SIG_PARAM_KEYS = DNS_AID_KEY_NAMES.filter((k) => k !== "sig");

/** Canonical JSON: sorted keys, no whitespace, non-ASCII kept (ensure_ascii=False). */
export function canonicalJson(obj: Record<string, unknown>): string {
  const sorted: Record<string, unknown> = {};
  for (const k of Object.keys(obj).sort()) sorted[k] = obj[k];
  return JSON.stringify(sorted);
}

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Params covered by the `svcb` claim, taken from the record (empty values treated as absent). */
export function sigParamsFromRecord(a: AgentRecord): Record<string, string> {
  const map: Record<string, string | null> = {
    cap: a.cap_uri,
    "cap-sha256": a.cap_sha256,
    bap: a.bap,
    policy: a.policy_uri,
    realm: a.realm,
    "connect-class": a.connect_class,
    "connect-meta": a.connect_meta,
    "enroll-uri": a.enroll_uri,
    "well-known": a.well_known_path,
  };
  const out: Record<string, string> = {};
  for (const k of SIG_PARAM_KEYS) {
    const v = map[k];
    if (v) out[k] = v;
  }
  return out;
}

/** `svcb` claim = base64url(SHA-256("svcb1:" + canonicalJson(params))). */
export async function svcbDigest(params: Record<string, string>): Promise<string> {
  const data = new TextEncoder().encode("svcb1:" + canonicalJson(params));
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return b64url(hash);
}

export function jwksUrls(zone: string): string[] {
  const z = zone.replace(/\.$/, "");
  return [`https://dns-aid.${z}/.well-known/dns-aid-jwks.json`, `https://${z}/.well-known/dns-aid-jwks.json`];
}

export interface SigPayload {
  fqdn: string;
  target: string;
  port: number;
  alpn: string;
  iat?: number;
  exp?: number;
  svcb?: string;
}

export interface VerifySigResult {
  status: SignatureStatus;
  verified: boolean | null;
  expires_at: number | null;
  algorithm: string | null;
  covers_params: boolean;
  detail?: string;
}

export interface JwksFetcher {
  (zone: string): Promise<JWK[]>;
}

// Shared across discover() calls, like Python's module-level _jwks_cache.
// A fresh fetcher per call refetched the JWKS for every discovery, with no
// in-flight dedupe and no memory of failures (the bug JWKS_NEGATIVE_TTL fixed).
const JWKS_CACHE_TTL_MS = 3_600_000; // Python JWKS_CACHE_TTL
const JWKS_NEGATIVE_TTL_MS = 30_000; // Python JWKS_NEGATIVE_TTL
const jwksCache = new Map<string, { until: number; keys: JWK[] }>();
const jwksNegative = new Map<string, number>();
const jwksInFlight = new Map<string, Promise<JWK[]>>();

/** Drop cached JWKS (tests, key rotation drills). */
export function clearJwksCache(): void {
  jwksCache.clear();
  jwksNegative.clear();
  jwksInFlight.clear();
}

export function defaultJwksFetcher(fetchImpl: typeof fetch = fetch, timeoutMs = 10_000, urlGuard?: UrlGuard): JwksFetcher {
  return async (zoneIn) => {
    const zone = zoneIn.replace(/\.$/, "").toLowerCase();
    const now = Date.now();
    const hit = jwksCache.get(zone);
    if (hit && now < hit.until) return hit.keys;
    const neg = jwksNegative.get(zone);
    if (neg && now < neg) return [];
    const pending = jwksInFlight.get(zone);
    if (pending) return pending;
    const p = (async () => {
      for (const url of jwksUrls(zone)) {
        const doc = (await safeFetchJson(url, {
          fetchImpl,
          timeoutMs,
          maxBytes: 65_536,
          ...(urlGuard ? { urlGuard } : {}),
        })) as { keys?: unknown } | null;
        if (doc && Array.isArray(doc.keys)) {
          const keys = doc.keys as JWK[];
          jwksCache.set(zone, { until: Date.now() + JWKS_CACHE_TTL_MS, keys });
          return keys;
        }
      }
      jwksNegative.set(zone, Date.now() + JWKS_NEGATIVE_TTL_MS);
      return [];
    })();
    jwksInFlight.set(zone, p);
    try {
      return await p;
    } finally {
      jwksInFlight.delete(zone);
    }
  };
}

function decodeJwsPart(part: string): unknown {
  const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
}

export async function verifyRecordSignature(
  a: AgentRecord,
  getJwks: JwksFetcher,
  now: number = Math.floor(Date.now() / 1000),
): Promise<VerifySigResult> {
  const none: VerifySigResult = { status: "not_signed", verified: null, expires_at: null, algorithm: null, covers_params: false };
  if (!a.sig) return none;
  const parts = a.sig.split(".");
  if (parts.length !== 3) return { ...none, status: "invalid", verified: false, detail: "not compact JWS" };
  let header: { alg?: string; kid?: string };
  try {
    header = decodeJwsPart(parts[0]!) as typeof header;
  } catch {
    return { ...none, status: "invalid", verified: false, detail: "bad header" };
  }
  if (header.alg !== "ES256") return { ...none, status: "invalid", verified: false, detail: `alg ${header.alg} not allowed` };

  const keys = (await getJwks(a.domain)).filter((k) => k.kty === "EC" && k.crv === "P-256" && (!k.use || k.use === "sig"));
  if (keys.length === 0) return { ...none, status: "no_key", verified: null, algorithm: "ES256" };
  const ordered = header.kid ? [...keys.filter((k) => k.kid === header.kid), ...keys.filter((k) => k.kid !== header.kid)] : keys;

  let payload: SigPayload | null = null;
  for (const jwk of ordered) {
    try {
      const key = await importJWK(jwk, "ES256");
      const { payload: raw } = await compactVerify(a.sig, key, { algorithms: ["ES256"] });
      payload = JSON.parse(new TextDecoder().decode(raw)) as SigPayload;
      break;
    } catch {
      /* next key */
    }
  }
  if (!payload) return { ...none, status: "invalid", verified: false, algorithm: "ES256", detail: "signature did not verify" };
  // A payload missing a claim, or with one of the wrong type, is invalid rather than a crash.
  if (
    typeof payload !== "object" ||
    typeof payload.fqdn !== "string" ||
    typeof payload.target !== "string" ||
    typeof payload.port !== "number" ||
    typeof payload.alpn !== "string" ||
    (payload.exp !== undefined && typeof payload.exp !== "number") ||
    (payload.svcb !== undefined && typeof payload.svcb !== "string")
  )
    return { ...none, status: "invalid", verified: false, algorithm: "ES256", detail: "malformed payload" };
  // No exp is treated as exp=0, i.e. expired (Python jwks.py does the same): a
  // signature that never expires cannot be revoked by letting it lapse.
  const exp = payload.exp ?? 0;
  if (exp < now) return { ...none, status: "expired", verified: false, algorithm: "ES256", expires_at: payload.exp ?? null };

  const eq = (x: string, y: string) => x.replace(/\.$/, "").toLowerCase() === y.replace(/\.$/, "").toLowerCase();
  const bound =
    eq(payload.fqdn, a.fqdn) && eq(payload.target, a.target_host) && payload.port === a.port && payload.alpn.toLowerCase() === a.protocol;
  if (!bound) return { ...none, status: "unbound", verified: false, algorithm: "ES256", expires_at: exp, detail: "endpoint claims do not match record" };

  if (payload.svcb) {
    const expect = await svcbDigest(sigParamsFromRecord(a));
    if (expect !== payload.svcb)
      return { ...none, status: "unbound", verified: false, algorithm: "ES256", expires_at: exp, detail: "svcb claim mismatch" };
    return { status: "verified", verified: true, expires_at: exp, algorithm: "ES256", covers_params: true };
  }
  return { status: "verified_endpoint_only", verified: true, expires_at: exp, algorithm: "ES256", covers_params: false };
}
