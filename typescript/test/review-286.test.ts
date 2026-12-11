// Copyright 2024-2026 The DNS-AID Authors
// SPDX-License-Identifier: Apache-2.0

/** Regression tests for the second #286 review (parity with the Python security fixes). */
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  buildAgentRecord,
  clearJwksCache,
  decodeWellKnown,
  defaultJwksFetcher,
  defaultUrlGuard,
  discover,
  encodeSvcbRdata,
  enrichFromAgentCard,
  isValidWellKnownPath,
  parseSvcbPresentation,
  presentationToRdata,
  resolveMcpEndpoint,
  RRTYPE,
  safeFetchJson,
  sigParamsFromRecord,
  svcbDigest,
  verifyRecordSignature,
  DnssecError,
} from "../src/index.js";
import type { AgentRecord, DnsAnswer, DnsResponse, DnsTransport, RrType, SvcbRdata } from "../src/index.js";
import { nodeUrlGuard } from "../src/node.js";

const rec = (text: string, owner?: string): AgentRecord =>
  buildAgentRecord({ name: "a", domain: "example.com", rdata: presentationToRdata(parseSvcbPresentation(text)), ttl: 60, ...(owner ? { owner } : {}) })!;

type Zone = Record<string, { svcb?: (string | SvcbRdata)[]; ad?: boolean }>;
class MemTransport implements DnsTransport {
  readonly kind = "mem";
  constructor(private zone: Zone) {}
  async query(name: string, type: RrType): Promise<DnsResponse> {
    const e = this.zone[name.replace(/\.$/, "").toLowerCase()];
    if (!e) return { rcode: "NXDOMAIN", ad: false, signed: false, answers: [] };
    const answers: DnsAnswer[] = [];
    if (type === RRTYPE.SVCB)
      for (const s of e.svcb ?? [])
        answers.push({ name, type, ttl: 300, rdata: encodeSvcbRdata(typeof s === "string" ? presentationToRdata(parseSvcbPresentation(s)) : s) });
    return { rcode: "NOERROR", ad: e.ad ?? false, signed: false, answers };
  }
}
const json = (body: unknown, init: ResponseInit = {}) => new Response(JSON.stringify(body), { status: 200, ...init });

describe("resolveMcpEndpoint never leaves the agent's host", () => {
  const agent = rec('1 mcp.example.com. alpn="mcp" port=443');
  const withDoc = (mcp: string): typeof fetch => async () => json({ endpoints: { mcp } });
  it("ignores an absolute URL on another host", async () => {
    expect(await resolveMcpEndpoint(agent, withDoc("https://attacker.net/mcp"))).toBe("https://mcp.example.com:443/mcp");
  });
  it("takes only the path of a same-host absolute URL", async () => {
    expect(await resolveMcpEndpoint(agent, withDoc("https://mcp.example.com:9999/rpc/mcp"))).toBe("https://mcp.example.com:443/rpc/mcp");
  });
  it("still accepts a relative path", async () => {
    expect(await resolveMcpEndpoint(agent, withDoc("v2/mcp"))).toBe("https://mcp.example.com:443/v2/mcp");
  });
});

describe("descriptor fetches are guarded", () => {
  const base = { timeoutMs: 1000, maxBytes: 1024 };
  it("does not follow redirects", async () => {
    let calls = 0;
    const f: typeof fetch = async (_u, init) => {
      calls++;
      expect(init?.redirect).toBe("manual");
      return new Response(null, { status: 302, headers: { location: "https://169.254.169.254/latest/meta-data" } });
    };
    expect(await safeFetchJson("https://agent.example.com/x.json", { ...base, fetchImpl: f })).toBeNull();
    expect(calls).toBe(1);
  });
  it("stops reading at the byte cap even without content-length", async () => {
    let pulled = 0;
    const big = new ReadableStream<Uint8Array>({
      pull(c) {
        pulled++;
        if (pulled > 50) c.close();
        else c.enqueue(new Uint8Array(512).fill(32));
      },
    });
    const f: typeof fetch = async () => new Response(big, { status: 200 });
    expect(await safeFetchJson("https://agent.example.com/x.json", { ...base, fetchImpl: f })).toBeNull();
    expect(pulled).toBeLessThan(10);
  });
  it("refuses a declared content-length over the cap", async () => {
    const f: typeof fetch = async () => new Response("{}", { status: 200, headers: { "content-length": "99999" } });
    expect(await safeFetchJson("https://agent.example.com/x.json", { ...base, fetchImpl: f })).toBeNull();
  });
  it.each(["https://169.254.169.254/", "https://10.0.0.1/", "https://[::1]/", "https://127.0.0.1/", "http://agent.example.com/", "https://u:p@agent.example.com/"])(
    "default guard refuses %s",
    async (u) => {
      expect(await defaultUrlGuard(new URL(u))).toBe(false);
    },
  );
  it("default guard allows a public https URL", async () => {
    expect(await defaultUrlGuard(new URL("https://agent.example.com/.well-known/agent-card.json"))).toBe(true);
  });
  it("node guard refuses a hostname that resolves to loopback", async () => {
    expect(await nodeUrlGuard(new URL("https://localhost/x"))).toBe(false);
  });
  it("card enrichment never fetches a blocked URL", async () => {
    let fetched = false;
    const f: typeof fetch = async () => {
      fetched = true;
      return json({});
    };
    const internal = rec('1 169.254.169.254. alpn="mcp"');
    await enrichFromAgentCard(internal, f, 1000);
    expect(fetched).toBe(false);
  });
});

describe("DNSSEC after an alias needs both answers validated", () => {
  const zone: Zone = {
    "chat.example.com": { svcb: ["0 target.example.net."], ad: true },
    "target.example.net": { svcb: ['1 . alpn="mcp" port=8443'], ad: false },
  };
  it("is not dnssec_validated when only the alias owner is signed", async () => {
    const r = await discover({ transport: new MemTransport(zone) }, "example.com", { name: "chat", protocol: "mcp", enrichEndpoints: false });
    expect(r.agents[0]!.dnssec_validated).toBe(false);
  });
  it("fails requireDnssec", async () => {
    await expect(
      discover({ transport: new MemTransport(zone) }, "example.com", { name: "chat", protocol: "mcp", enrichEndpoints: false, requireDnssec: true }),
    ).rejects.toBeInstanceOf(DnssecError);
  });
  it("root target '.' after an alias is the alias target, not the primary name", async () => {
    const r = await discover({ transport: new MemTransport(zone) }, "example.com", { name: "chat", protocol: "mcp", enrichEndpoints: false });
    expect(r.agents[0]!.target_host).toBe("target.example.net");
  });
  it("root target '.' at the legacy owner is the legacy name", async () => {
    const legacy: Zone = { "_chat._mcp._agents.example.com": { svcb: ['1 . alpn="mcp"'] } };
    const r = await discover({ transport: new MemTransport(legacy) }, "example.com", {
      name: "chat",
      protocol: "mcp",
      allowLegacy: true,
      enrichEndpoints: false,
    });
    expect(r.agents[0]!.target_host).toBe("_chat._mcp._agents.example.com");
  });
});

describe("well-known matches Python", () => {
  const wk = (bytes: Uint8Array) =>
    buildAgentRecord({
      name: "a",
      domain: "example.com",
      ttl: 60,
      rdata: { priority: 1, target: "mcp.example.com", params: new Map([[1, new Uint8Array([3, 109, 99, 112])], [65409, bytes]]) },
    })!;
  const entry = (s: string) => {
    const b = new TextEncoder().encode(s);
    return new Uint8Array([b.length >> 8, b.length & 0xff, ...b]);
  };
  it("decodes the wk-01 length-prefixed format", () => {
    expect(wk(entry("modelmarket.json")).well_known_path).toBe("modelmarket.json");
    expect(decodeWellKnown(new Uint8Array([...entry("../x"), ...entry("agent-card.json")]))).toEqual(["../x", "agent-card.json"]);
    expect(wk(new Uint8Array([...entry("../x"), ...entry("agent-card.json")])).well_known_path).toBe("agent-card.json");
  });
  it("keeps the plain string form", () => {
    expect(wk(new TextEncoder().encode("agent-card.json")).well_known_path).toBe("agent-card.json");
  });
  it.each(["../etc", "/a/../b", "/a//b", "a?b", "/x%2e", "a b", "", "x".repeat(129)])("rejects %j", (v) => {
    expect(isValidWellKnownPath(v)).toBe(false);
  });
});

describe("JWKS is cached across discover() calls", () => {
  beforeEach(() => clearJwksCache());
  afterEach(() => clearJwksCache());
  it("fetches once for two fetchers and dedupes concurrent calls", async () => {
    let calls = 0;
    const f: typeof fetch = async () => {
      calls++;
      return json({ keys: [{ kty: "EC", crv: "P-256", x: "x", y: "y" }] });
    };
    await Promise.all([defaultJwksFetcher(f)("example.com"), defaultJwksFetcher(f)("example.com")]);
    await defaultJwksFetcher(f)("example.com");
    expect(calls).toBe(1);
  });
  it("remembers a failure for the negative TTL", async () => {
    let calls = 0;
    const f: typeof fetch = async () => {
      calls++;
      return new Response("", { status: 404 });
    };
    await defaultJwksFetcher(f)("example.org");
    await defaultJwksFetcher(f)("example.org");
    expect(calls).toBe(2); // both well-known URLs once, then cached as missing
  });
});

describe("RFC 9460 mandatory and length checks", () => {
  it("skips a record that mandates a key we don't implement", () => {
    expect(buildAgentRecord({ name: "a", domain: "example.com", ttl: 60, rdata: presentationToRdata(parseSvcbPresentation('1 a.example.com. alpn="mcp" mandatory=alpn,key65499 key65499="x"')) })).toBeNull();
  });
  it("keeps a record whose mandatory keys are all supported", () => {
    expect(rec('1 a.example.com. alpn="mcp" port=443 mandatory=alpn,port')).not.toBeNull();
  });
  it.each([
    ["ipv4hint", new Uint8Array([192, 0, 2, 1, 9])],
    ["ipv6hint", new Uint8Array(17)],
    ["alpn", new Uint8Array([9, 97])],
  ])("a bad %s length throws (the record is dropped)", (key, bytes) => {
    const num = { ipv4hint: 4, ipv6hint: 6, alpn: 1 }[key]!;
    const params = new Map<number, Uint8Array>([[1, new Uint8Array([3, 109, 99, 112])], [num, bytes]]);
    expect(() => buildAgentRecord({ name: "a", domain: "example.com", ttl: 60, rdata: { priority: 1, target: "a.example.com", params } })).toThrow();
  });
});

describe("card skills", () => {
  it("become capabilities even when the card names no endpoint path", async () => {
    const f: typeof fetch = async () => json({ skills: [{ id: "search" }] });
    const out = await enrichFromAgentCard(rec('1 a.example.com. alpn="mcp"'), f, 1000);
    expect(out.capabilities).toEqual(["search"]);
    expect(out.capability_source).toBe("agent_card");
  });
});

describe("parity with the Python oracle", () => {
  const fx = JSON.parse(readFileSync(new URL("./fixtures/python-signed.json", import.meta.url), "utf8"));
  it("reproduces Python's svcb digest for a fixed parameter set", async () => {
    expect(await svcbDigest(fx.fixed_digest.params)).toBe(fx.fixed_digest.digest);
  });
  it("reproduces Python's digest for the published record's params", async () => {
    const r = buildAgentRecord({ name: fx.name, domain: fx.domain, rdata: presentationToRdata(parseSvcbPresentation(fx.svcb)), ttl: 60 })!;
    expect(sigParamsFromRecord(r)).toEqual(Object.fromEntries(Object.entries(fx.params).filter(([k]) => k !== "sig")));
    expect(await svcbDigest(sigParamsFromRecord(r))).toBe(fx.svcb_digest);
  });
  it("verifies a JWS signed by dns-aid-core with its exported JWK", async () => {
    const r = buildAgentRecord({ name: fx.name, domain: fx.domain, rdata: presentationToRdata(parseSvcbPresentation(fx.svcb)), ttl: 60 })!;
    const v = await verifyRecordSignature(r, async () => fx.jwks.keys);
    expect(v.status).toBe("verified");
    expect(v.covers_params).toBe(true);
  });
});
