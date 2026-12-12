# @dns-aid/core

DNS-AID (draft-mozleywilliams-dnsop-dnsaid-02) agent discovery and verification for TypeScript.

- Native RFC 9460 SVCB/HTTPS codec (Node, Bun and Deno have none).
- Pluggable transports: `Do53Transport` (Node UDP/TCP, system resolver, default) and
  `DohTransport` (RFC 8484 wire format, any runtime with `fetch`).
- DNSSEC: EDNS0 DO bit set, resolver AD flag surfaced as `dnssec_validated`; `requireDnssec` gate.
- `sig` SvcParam verification: compact JWS ES256, canonical payload and `svcb` digest identical
  to dns-aid-core, checked against fixtures signed by the Python library.
- Capability descriptor fetch (`cap`, then `well-known`) with the `cap-sha256` pin checked:
  a mismatch refuses the record, and `cap_sha256_verified` is true only when the pin covered
  the bytes the capabilities came from.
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

Discovery fetches descriptors (`cap` document, agent card, `agent.json`, JWKS) at URLs that
come from someone else's DNS, and enrichment is on by default. Every fetch refuses redirects,
streams the body against a byte cap, and passes the URL through a guard first:

- `defaultUrlGuard` (core): https only, no credentials in the URL, and no IP literal outside
  public unicast. IPv6 literals are parsed to bytes, so the embedded IPv4 in mapped
  (`::ffff:7f00:1`), IPv4-compatible (`::7f00:1`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`)
  and 6to4 (`2002::/16`) forms is checked too. Anything that doesn't parse is refused. It
  can't resolve hostnames.
- `nodeUrlGuard` (`@dns-aid/core/node`, the default there): the same, plus every address the
  hostname resolves to must be public, so a public name pointing at `169.254.169.254` or
  `10.0.0.0/8` is refused.
- `pinnedFetch` (`@dns-aid/core/node`, the default `fetch` there): the guard resolves the
  name and the fetch would resolve it again, so a hostile DNS server with a short TTL could
  answer differently the second time (DNS rebinding). `pinnedFetch` does the address check
  inside the connection's own lookup instead, so it connects to the address it checked.

Pass your own `urlGuard` in the discoverer deps to change the policy. With your own `fetch`
(in `deps` or `opts`) the guard still runs but the pinning doesn't, so rebinding protection is
then best-effort. Outside Node there is no DNS API, so it is best-effort there too.

A SVCB TargetName must be a host name (LDH labels, plus underscore for legacy owners) or the
record is skipped, so a target can't carry URL syntax such as `evil:8443/p?`. A descriptor can
only contribute a path: host and port always come from DNS, and an absolute URL to another
host is ignored (same rule as dns-aid-core).

Capabilities from TXT, a descriptor or an agent card are kept only if they match
`[A-Za-z0-9_-]{1,1024}`; anything else is dropped, as in dns-aid-core.

## SVCB rules

- AliasMode: an alias makes the ServiceMode records beside it ignored, and the alias is
  followed once (RFC 9460 §2.4.2). An alias target of `.` means the service is unavailable
  and returns no record (§2.5.1).
- One record per protocol at an owner, by SvcPriority. With a `protocol` filter, the
  lowest-priority record naming it.
- `mandatory` (§8): every listed key must be present, the list must be strictly increasing and
  must not name key 0, and each key must be one this client implements. `connect-class`,
  `connect-meta` and `enroll-uri` are carried on the record but not acted on, so a record
  that mandates them is skipped.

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
`ts-v0.1.0`), and the npm package is published from those tags only, by
`.github/workflows/typescript-release.yml` with npm provenance. The tag must match
`package.json`'s version or the workflow stops. The code lives in
`typescript/` of dns-aid-core while Python is the reference implementation: a parity fix
lands in the same PR as the Python change it mirrors.

Not yet implemented: `verify()` security score,
DANE, catalog pointers, publishing. See [DESIGN.md](DESIGN.md).

Tests: `npm test` (offline vectors from dns-aid-core, including Python-signed fixtures),
`npm run test:live` (system resolver).
