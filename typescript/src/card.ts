// Copyright 2024-2026 The DNS-AID Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * HTTP enrichment: agent card (A2A-style) and MCP endpoint resolution.
 * Mirrors dns-aid-core discoverer._apply_agent_card and invoke.resolve_mcp_endpoint.
 */
import { sanitizeCapabilities } from "./capabilities.js";
import { safeFetchJson, type UrlGuard } from "./fetch.js";
import type { AgentRecord } from "./types.js";

export interface AgentCard {
  skills?: Array<{ id?: string; name?: string }>;
  metadata?: { endpoints?: Record<string, string> };
  securitySchemes?: Record<string, { type?: string; scheme?: string }>;
  authentication?: { schemes?: string[] };
  auth?: { type?: string };
}

/**
 * The path a descriptor may contribute, or null. DNS says where the agent is;
 * a card or agent.json only says which path on it. A relative path is used
 * as-is; an absolute URL contributes its path (and query) only when it names
 * the same host, and host:port always stay DNS's. Following an off-host URL
 * would let the document move the session, and the caller's token with it.
 */
export function descriptorPath(value: unknown, host: string): string | null {
  if (typeof value !== "string" || !value) return null;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(value)) return value.startsWith("/") ? value : `/${value}`;
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return null;
  }
  const same = u.hostname.toLowerCase() === host.toLowerCase().replace(/\.$/, "");
  return same && /^https?:$/.test(u.protocol) ? `${u.pathname}${u.search}` : null;
}

export function authTypeFromCard(card: AgentCard): string | null {
  if (card.auth?.type) return card.auth.type;
  const scheme = card.securitySchemes ? Object.values(card.securitySchemes)[0] : undefined;
  if (scheme?.type === "oauth2") return "oauth2";
  if (scheme?.type === "http" && scheme.scheme) return scheme.scheme === "bearer" ? "bearer" : scheme.scheme;
  if (scheme?.type === "apiKey") return "api_key";
  const legacy = card.authentication?.schemes?.[0];
  return legacy ? legacy.toLowerCase() : null;
}

/** Apply `/.well-known/agent-card.json` to a record (endpoint path, auth, capabilities). */
export async function enrichFromAgentCard(
  a: AgentRecord,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  urlGuard?: UrlGuard,
): Promise<AgentRecord> {
  if (a.endpoint_override) return a;
  const card = (await safeFetchJson(`https://${a.target_host}/.well-known/agent-card.json`, {
    fetchImpl,
    timeoutMs,
    maxBytes: 262_144,
    ...(urlGuard ? { urlGuard } : {}),
  })) as AgentCard | null;
  if (!card || typeof card !== "object") return a;
  const out: AgentRecord = { ...a };
  // Skills become capabilities whether or not the card names an endpoint
  // path (Python's _apply_agent_card doesn't tie the two together).
  // cap_uri and well_known name the operator's declared descriptor, so the
  // card doesn't override them (Python _apply_agent_card).
  if (a.capability_source !== "cap_uri" && a.capability_source !== "well_known") {
    const skills = sanitizeCapabilities((Array.isArray(card.skills) ? card.skills : []).map((s) => s?.id ?? s?.name));
    if (skills.length) {
      out.capabilities = skills;
      out.capability_source = "agent_card";
    }
  }
  // Python builds https://{target}:{port}{path} too.
  const cardPath = descriptorPath(card.metadata?.endpoints?.[a.protocol], a.target_host);
  if (cardPath) {
    out.endpoint_override = `https://${a.target_host}:${a.port}${cardPath}`;
    out.endpoint_url = out.endpoint_override;
    out.endpoint_source = "dns_svcb_enriched";
  }
  out.auth_type = authTypeFromCard(card) ?? a.auth_type;
  return out;
}

/** For `alpn=mcp`: final URL to open a streamable-HTTP session on. */
export async function resolveMcpEndpoint(
  a: AgentRecord,
  fetchImpl: typeof fetch = fetch,
  timeoutMs = 5000,
  urlGuard?: UrlGuard,
): Promise<string> {
  const base = a.endpoint_url;
  const u = new URL(base);
  if (u.pathname && u.pathname !== "/") return base;
  const root = base.replace(/\/$/, "");
  const doc = (await safeFetchJson(`${root}/.well-known/agent.json`, {
    fetchImpl,
    timeoutMs,
    maxBytes: 102_400,
    ...(urlGuard ? { urlGuard } : {}),
  })) as { endpoints?: { mcp?: unknown } } | null;
  // Same rule as the card: base + path, never an absolute URL to another
  // host. An agent.json saying https://attacker.net/mcp must not move the
  // MCP session there (Python's resolve_mcp_endpoint does base + path).
  const path = descriptorPath(doc?.endpoints?.mcp, u.hostname);
  return path ? `${root}${path}` : `${root}/mcp`;
}
