# @dns-aid/core

DNS-AID (draft-mozleywilliams-dnsop-dnsaid-02) agent discovery and verification for TypeScript.

- Native RFC 9460 SVCB/HTTPS codec (Node, Bun and Deno have none).
- Pluggable transports: `Do53Transport` (Node UDP/TCP, system resolver, default) and
  `DohTransport` (RFC 8484 wire format, any runtime with `fetch`).
- DNSSEC: EDNS0 DO bit set, resolver AD flag surfaced as `dnssec_validated`; `requireDnssec` gate.
- `sig` SvcParam verification: compact JWS ES256, canonical payload and `svcb` digest identical
  to dns-aid-core, checked against fixtures signed by the Python library.
- Agent-card enrichment (`/.well-known/agent-card.json`) and `resolveMcpEndpoint()`.
- Output shapes use the same field names as the Python `AgentRecord`, `DiscoveryResult`.

```ts
import { resolveMcpEndpoint } from "@dns-aid/core";
import { discover } from "@dns-aid/core/node";

// Node defaults: Do53Transport (system resolvers) and nodeUrlGuard.
const r = await discover("example.com", { protocol: "mcp" });
for (const a of r.agents) {
  const url = await resolveMcpEndpoint(a);        // e.g. https://mcp.example.com:443/mcp
  console.log(a.fqdn, url, a.dnssec_validated, a.signature_status);
}
```

Requires Node 20.19+ (WebCrypto, `fetch`, and `require()` of ES modules). The package is
ESM; CommonJS callers can `require("@dns-aid/core")` on those Node versions.

## Fetch safety

Discovery fetches descriptors (agent card, `agent.json`, JWKS) at URLs that come from someone
else's DNS, and card enrichment is on by default. Every fetch refuses redirects, streams the
body against a byte cap, and passes the URL through a guard first:

- `defaultUrlGuard` (core): https only, no credentials in the URL, no IP literal in a private,
  loopback, link-local, CGNAT or multicast range. It can't resolve hostnames.
- `nodeUrlGuard` (`@dns-aid/core/node`, the default there): the same, plus every address the
  hostname resolves to must be public, so a public name pointing at `169.254.169.254` or
  `10.0.0.0/8` is refused.

Pass your own as `urlGuard` in the discoverer deps to change the policy. A descriptor can only
contribute a path: host and port always come from DNS, and an absolute URL to another host is
ignored (same rule as dns-aid-core).

## DNSSEC

`dnssec_validated` reports the resolver's AD bit; after an AliasMode hop both answers must
carry it. The AD bit is only as trustworthy as the path to the resolver: from a non-local
resolver over plain UDP it can be forged by anyone on the path. Use a validating resolver on
the same host, or DoH to one you trust, before relying on `requireDnssec`.

## Runtimes

Node 20.19+, Bun and Deno. Browsers and edge runtimes are not supported as-is: the DNS
message layer uses `dns-packet`, which needs `Buffer`. With a `Buffer` polyfill (or Cloudflare
Workers' `nodejs_compat`), `DohTransport` works there; the default guard can't resolve
hostnames in those environments.

`DohTransport({ url: "https://your-resolver.example/dns-query" })`: public DoH endpoints are
often blocked on corporate networks; prefer the organisation's resolver.

## Releases

Versioned independently of the Python package. Release tags are `ts-vX.Y.Z` (for example
`ts-v0.1.0`), and the npm package is published from those tags only. The code lives in
`typescript/` of dns-aid-core while Python is the reference implementation: a parity fix
lands in the same PR as the Python change it mirrors.

Not yet implemented: `cap` document fetch and `cap-sha256` pin, `verify()` security score,
DANE, catalog pointers, publishing. See [DESIGN.md](DESIGN.md).

Tests: `npm test` (offline vectors from dns-aid-core, including Python-signed fixtures),
`npm run test:live` (system resolver).
