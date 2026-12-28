// Copyright 2024-2026 The DNS-AID Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Capability descriptor tier (cap / well-known) and capability sanitizing.
 * Mirrors dns-aid-core core/cap_fetcher.py and utils/validation
 * sanitize_discovered_capabilities.
 */
import { safeFetchBytes, type UrlGuard } from "./fetch.js";
import type { AgentRecord } from "./types.js";

/** Same cap as Python's _MAX_CAP_RESPONSE_BYTES. */
export const MAX_CAP_DOCUMENT_BYTES = 256_000;

const CAPABILITY_RE = /^[A-Za-z0-9_-]{1,1024}$/;

/**
 * Keep only capability identifiers that match `[A-Za-z0-9_-]{1,1024}`,
 * ASCII only. Surrounding whitespace is stripped, duplicates are dropped and
 * case is kept. Anything else is dropped rather than raising, so one bad
 * publisher can't break discovery; the values come from someone else's DNS
 * or HTTP and end up in an LLM's tool list.
 */
export function sanitizeCapabilities(values: unknown): string[] {
  const list = typeof values === "string" ? [values] : Array.isArray(values) ? values : [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const v of list) {
    if (typeof v !== "string") continue;
    const s = v.trim();
    if (!CAPABILITY_RE.test(s) || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
  }
  return out;
}

/** Capabilities from a descriptor: `capabilities` (strings or {name|id}), else A2A `skills`. */
export function extractCapabilities(doc: unknown): string[] {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return [];
  const d = doc as Record<string, unknown>;
  const pick = (items: unknown[]): unknown[] =>
    items.map((x) => (typeof x === "string" ? x : x && typeof x === "object" ? ((x as Record<string, unknown>).name ?? (x as Record<string, unknown>).id) : null));
  if (Array.isArray(d.capabilities) && d.capabilities.length) {
    const first = d.capabilities[0];
    if (typeof first === "string") return sanitizeCapabilities(d.capabilities);
    if (first && typeof first === "object") return sanitizeCapabilities(pick(d.capabilities));
  }
  if (Array.isArray(d.skills) && d.skills.length) {
    return sanitizeCapabilities(
      d.skills.map((x) => (x && typeof x === "object" ? ((x as Record<string, unknown>).id ?? (x as Record<string, unknown>).name) : null)),
    );
  }
  return [];
}

/** The `cap-sha256` form of a digest: unpadded base64url SHA-256. */
export async function capDigest(body: Uint8Array): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", body as Uint8Array<ArrayBuffer>));
  let bin = "";
  for (const b of hash) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The descriptor URL a record names: an https `cap` first, else its well-known URL. */
export function descriptorUrl(a: AgentRecord): { url: string; source: "cap_uri" | "well_known" } | null {
  if (a.cap_uri && /^https:\/\//i.test(a.cap_uri)) return { url: a.cap_uri, source: "cap_uri" };
  if (a.well_known_url) return { url: a.well_known_url, source: "well_known" };
  return null;
}

/**
 * Fetch the record's descriptor and apply it. Returns null when the record
 * must be refused: it pins `cap-sha256` and the bytes don't match (draft-02
 * §6.1). A fetch or parse failure keeps the record; when a descriptor was
 * declared but couldn't be fetched and nothing else supplied capabilities,
 * the source is `descriptor_unreachable`.
 *
 * `cap_sha256_verified` is true only when the pin was checked against the
 * very bytes the capabilities came from.
 */
export async function applyCapabilityDescriptor(
  a: AgentRecord,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  urlGuard?: UrlGuard,
): Promise<AgentRecord | null> {
  const d = descriptorUrl(a);
  if (!d) return a;
  const body = await safeFetchBytes(d.url, {
    fetchImpl,
    timeoutMs,
    maxBytes: MAX_CAP_DOCUMENT_BYTES,
    ...(urlGuard ? { urlGuard } : {}),
  });
  if (body === null) {
    return a.capabilities.length ? a : { ...a, capability_source: "descriptor_unreachable" };
  }
  if (a.cap_sha256 && (await capDigest(body)) !== a.cap_sha256) return null;
  let doc: unknown;
  try {
    doc = JSON.parse(new TextDecoder().decode(body));
  } catch {
    return a;
  }
  const caps = extractCapabilities(doc);
  if (!caps.length) return a;
  return { ...a, capabilities: caps, capability_source: d.source, cap_sha256_verified: a.cap_sha256 !== null };
}
