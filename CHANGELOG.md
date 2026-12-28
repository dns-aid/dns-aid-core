# Changelog

All notable changes to DNS-AID will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **DNSimple DNS backend** — new `DNSimpleBackend` for the DNSimple API v2 with
  an API access token (`DNSIMPLE_TOKEN`). Install with `dns-aid[dnsimple]`.
  Private-use SVCB keys (`key65400`–`key65409`) go directly into the SVCB
  record. Each TXT value is a separate API record. The account ID is found
  from `/v2/whoami` when `DNSIMPLE_ACCOUNT_ID` is not set. `DNSIMPLE_BASE_URL`
  selects the sandbox. The backend uses the individual record endpoints, so a
  replacement is not atomic. A publish replaces only the SVCB and TXT records
  that DNS-AID owns at the name, and does not change the records of other
  protocols and other publishers. The backend keeps equal records, updates the
  other replaceable records in place, creates and deletes as the last steps, and tries to
  undo its recorded changes if a request fails. This undo is best-effort: the
  old records do not always come back, and a record that is created again
  gets a new ID. The backend removes a trailing dot from the SVCB target (the
  API refuses it) and refuses an SVCB param value with a double quote or a
  backslash (the API cannot keep it). Available in the CLI
  (`--backend dnsimple`), `dns-aid doctor` and the MCP tools.
- **`@dns-aid/core` TypeScript library (`typescript/`).** Discovery and `sig`
  verification for Node 20.19+, Bun and Deno, with the same `AgentRecord` field names as
  the Python package: native RFC 9460 SVCB codec, Do53 and DoH transports, the AD flag as
  `dnssec_validated`, the `cap`/`well-known` descriptor tier with the `cap-sha256` pin,
  agent-card enrichment, and JWS checked against Python-signed fixtures. Descriptor
  fetches refuse redirects, private addresses (IPv6 literals included, with mapped,
  NAT64 and 6to4 forms unwrapped) and non-host TargetNames; the Node entry pins the
  connection to the address it checked. Released separately as `ts-vX.Y.Z` tags through
  `typescript-release.yml`, with npm provenance.
- **`SDKConfig.verify_freshness_seconds`** (env `DNS_AID_VERIFY_FRESHNESS_SECONDS`,
  default 0 = off). `invoke()` re-resolves an agent discovered longer ago than
  this and refuses the call (`error_type="stale_record"`) if its target, port
  or `cap-sha256` changed, or if DNSSEC or DANE verification it originally
  passed no longer holds. `SDKConfig.require_dnssec` (env
  `DNS_AID_REQUIRE_DNSSEC`) also requires DNSSEC on that re-resolution.
  `AgentRecord.discovered_at` is set by `discover()` and `discover_at_fqdn()`.
  From #132 by @nicknacnic.
- **`--resolver` / `nameservers=` to choose the recursive resolver for `discover` and
  `verify`.** Lookups used `/etc/resolv.conf`, so the reported AD bit was whatever the
  host's resolver said. `dns-aid discover` and `dns-aid verify` take `--resolver`
  (alias `--nameserver`, repeatable: IP, `IP#port`, `[v6]:port` or an `https://` DoH
  URL); `discover()`, `discover_at_fqdn()` and `verify()` take `nameservers=`; the MCP
  tools take `resolver=`, limited to plain IPs on port 53. New public module
  `dns_aid.core.resolver`. HTTP fetches still use the system resolver.
- **`InvocationSignal.resolved_endpoint` and the `dns_aid.agent.resolved_endpoint`
  span attribute** report the MCP path `AgentClient.invoke()` resolved at
  invoke time (from `/.well-known/agent.json` or the `/mcp` convention guess)
  when it differs from the discovered endpoint, which `agent_endpoint` and
  `dns_aid.agent.endpoint` keep carrying. HTTPS and A2A never set it. The field
  is `None` and the attribute is left off when the endpoint was called as-is;
  the HTTP push payload only includes it when set. `user:pass@` userinfo is
  stripped as for `dns_aid.agent.endpoint`; query strings are not (#293).

### Changed

- **`publish()` and `dns-aid publish` refuse an invalid capability.** A
  capability that isn't letters, digits, `-` or `_` (1-64 characters) now raises
  `ValidationError` (the CLI prints one error line and exits 1) instead of being
  published as given; empty entries are still skipped. Callers passing free
  text in `capabilities` need to change it.
- **The SDK's MCP client now runs on mcp 2.x, and the `mcp` ceiling is raised
  to `<3.0.0`** (#291). On 2.x the client uses `streamable_http_client` with an
  `httpx2.AsyncClient` built by the same telemetry factory, so headers, auth,
  timeouts, cost/TLS capture and trace propagation carry over. Auth handlers
  are wrapped as `httpx2.Auth`, result fields are read under either spelling
  (`is_error`/`isError` and so on), and httpx2 timeouts and connect errors map
  to the same statuses as before. mcp 2.x reports a 405/406 on the handshake
  as an `MCPError` instead of an `HTTPStatusError`, so the legacy fallback now
  also keys off the recorded HTTP status. A new `mcp-2x-client` CI job runs the
  SDK and server tests on 2.x, including round trips against a real 2.x server
  over SSE and JSON. The lock file stays on 1.x.
  Two behaviours differ on 2.x: a 404 on the first POST now falls back to the
  legacy transport, which 1.x did not do, and `follow_redirects=True` is
  ignored, so cross-origin redirects that 1.x followed are refused.

### Security

- **Discovered capabilities are validated on ingest, not only on publish.**
  Every source (TXT `capabilities=`, capability document, agent card, HTTP
  index, ARD catalog) is authored by the queried domain and reached callers
  verbatim, for the MCP tools straight into an LLM's context: one TXT record
  `capabilities=ticket-lookup,SYSTEM NOTE: ...` came back with the sentence
  intact. Only identifiers (`[A-Za-z0-9_-]`, up to 1024 characters, the ARD
  bound) are kept; anything else is dropped with a
  `dns_aid.capability_dropped` warning, case is preserved, and a card or
  index whose values are all invalid no longer replaces valid ones. `publish()`
  and `dns-aid publish` refuse an invalid capability instead of dropping it.
  `docs/rfc/security-considerations.md` §2.2 now describes this instead of an
  unimplemented five-value vocabulary. Takes over #251 by Igor Racic.
- **`resolve_mcp_endpoint()` now applies the SSRF guard before probing
  `/.well-known/agent.json`.** The host comes from DNS, which the endpoint's
  publisher controls, so the probe now goes through `validate_fetch_url` like
  every other DNS- or metadata-derived fetch. A blocked URL (private, loopback,
  link-local) is not fetched and the `/mcp` convention is used; the
  `DNS_AID_FETCH_ALLOWLIST` override applies as elsewhere.
- **Bumped dependency floors to clear the Dependency Audit gate** — `mcp` to
  `>=1.30.0` (CVE-2026-59951, unreclaimed stateful Streamable HTTP sessions),
  `pyjwt` to `>=2.15.0` (PYSEC-2026-4140..4152 and PYSEC-2026-4183),
  `urllib3` to `>=2.8.0` (PYSEC-2026-4175/4176/4177) and `certifi` to
  `>=2026.10.19` (PYSEC-2026-4320 / GHSA-6q48-6c7w-9gw2, compromised emSign
  ECC Root CA - G3).
- **Bumped `dnspython` floor to `>=2.9.2`** (CVE-2026-128089, fixed in
  2.9.2; also covers CVE-2026-114605 / GHSA-45c3-73f7-pv4m, fixed in 2.9.0).
  A crafted DNS message could make `dns.name.from_wire_parser()` burn
  excessive CPU on name decompression; every discovery lookup parses
  untrusted wire-format responses.
- **SVCB TargetName validation** — the `publish()` endpoint and
  `SvcbRecord.target` now must be one DNS name: the root `.`, or labels of 1
  to 63 letters, digits, hyphens or underscores, with an optional trailing
  dot. `publish()` removes the trailing dot of the endpoint, and writes the
  endpoint `.` as the owner name `{name}.{domain}` (RFC 9460 §2.5.2). Before
  this change, a target such as `agent.example.test key65400="x"`
  went into the SVCB presentation format and added a SvcParamKey. The Python
  `publish()` API and the CLI did not refuse it (the MCP tools did). The
  DNSimple backend also refuses such a target on a direct call. Discovery
  does not make this check: one unusual target does not drop the other agents
  at the same owner. The underscore rule of draft-02 §3.2 does not change.
- **Bumped `opentelemetry-*` floors to `>=1.45.2`** in the `otel` extra
  (CVE-2026-114603, fixed in 1.45.1; CVE-2026-126360, fixed in 1.45.2, in
  `opentelemetry-api`). `opentelemetry-sdk` and the OTLP gRPC exporter move
  in lockstep.
- **Added a `pyasn1>=0.6.5` floor to the `cloud-dns` extra**
  (CVE-2026-119194..119197). It is pulled transitively via `google-auth` ->
  `pyasn1-modules`.
- **`safe_fetch_bytes()` checks every redirect hop against the SSRF policy.** Only
  the first URL was vetted, so a public descriptor host could redirect the fetch to
  a private, loopback or metadata address, or to plain `http`. Each hop now goes
  through `validate_fetch_url_async()` and a refused hop raises `UnsafeURLError`.
  This covers discovery's `fetch_cap_document()` as well as `dns-aid verify`: the
  descriptor counts as not fetched, so the record is kept with
  `cap_sha256_verified=False`. A hop's address is vetted but not pinned, so DNS
  rebinding on a redirect hop is not covered.
- **An A2A agent card can no longer move a call's credentials to another
  origin.** `resolve_a2a_endpoint` swapped the endpoint for the card's `url`
  whenever the hostname matched, ignoring scheme and port, so a card saying
  `http://agent.example:8080/...` received the caller's credentials in
  plaintext on another port. The card's `url` is now used only when scheme,
  host and port all match the given or DNS-discovered endpoint; otherwise the
  call stays on that endpoint. Applies to both endpoint mode and DNS discovery.

### Fixed

- **Cloud DNS and Akamai Edge DNS no longer overwrite other publishers' TXT and
  SVCB records at an agent owner.** `create_txt_record` and `create_svcb_record`
  replaced the whole RRset, so publishing an agent removed SPF, DKIM,
  site-verification and other publishers' TXT records, and the SVCB records of
  other agent protocols. Both backends now read the RRset and replace only the
  RRs DNS-AID owns, using the same `_ownership` rules as Route 53 and Cloudflare
  (#341, part of #246).
- **`dns-aid verify` reports DNSSEC detail for the agent's own zone, not a
  parent's.** `_check_dnssec_detail` walked up the name and took the DNSKEY
  algorithm, NSEC3PARAM and DS records from whichever ancestor answered, so an
  agent in an unsigned zone under `.com` showed `.com`'s algorithm and a chain
  depth of 1, and a signed zone using NSEC showed `nsec3_present: true` when
  its TLD uses NSEC3. It now finds the agent's zone apex (the SOA owner), reads
  DNSKEY and NSEC3PARAM there only, and counts DS records from that apex up,
  stopping at the first zone without one. If an SOA query times out or fails,
  the walk stops there rather than treat the name as inside a zone, so a DNS
  failure leaves the detail empty instead of reporting a parent zone. An
  unsigned zone now reports no algorithm, chain depth 0 and no NSEC3.
  `security_score` does not use these fields and is unchanged.
  ([#306](https://github.com/dns-aid/dns-aid-core/issues/306))
- **`dns-aid verify` no longer takes an agent name that is a CNAME for a zone
  apex.** The SOA query follows the CNAME, so an agent name aliased to another
  zone's apex passed the apex check, and the detail described the alias
  target's zone. Only an SOA owned by the queried name now counts, so the walk
  goes on to the zone that holds the CNAME. Follow-up to
  [#342](https://github.com/dns-aid/dns-aid-core/pull/342).
- **`dns-aid discover --require-dnssec` reports a refusal as an error, not a
  traceback.** When the DNSSEC requirement refused one or more agents, the CLI
  let `DNSSECError` propagate, printing a full Python traceback and, with
  `--json`, nothing on stdout. It now prints one `DNSSEC validation failed:`
  line on stderr in text mode, or an `{"error": {"class": "DNSSECError",
  "message": ...}}` object on stderr with `--json` (the `error` envelope that
  `dns-aid directory` uses), and exits with code 1.
  ([#295](https://github.com/dns-aid/dns-aid-core/issues/295))
- **`dns-aid verify` accepts a ServiceMode TargetName of `.`** (RFC 9460
  §2.5.2: the owner name). `_check_svcb_record` stripped the dot, reported
  the record as invalid with an empty target, and the DANE, endpoint and TLS
  checks were skipped. The owner is the name the answer was found at, so
  behind a CNAME it is the canonical name. An AliasMode `0 .` (§2.5.1: no
  service) stays invalid.

- **`dns-aid verify` now checks `cap-sha256` against the descriptor actually
  served.** It scored a record 100/100 without fetching the descriptor, so a
  record that discovery refuses (draft-02 §6.1) still verified as Excellent.
  `VerifyResult` gains `cap_sha256_status` (`match`, `mismatch`, `unverified`,
  `absent`) and `cap_sha256_note`, also returned by the MCP `verify_agent_dns`
  tool and printed by the CLI. A mismatch withholds the 20 SVCB points and rates
  the record "Poor"; `unverified` and `absent` do not change the score. The
  descriptor URL follows discovery's precedence and well-known decoding, uses the
  owner name for a ServiceMode TargetName of `.`, and the digest is compared
  exactly, so a padded or whitespace-trailing value is a mismatch in both.
  New helpers in `dns_aid.core.cap_fetcher`: `cap_digest()`, `descriptor_url()`
  and `check_cap_digest()`. `verify` also reports the lowest-SvcPriority record
  instead of the first in the answer, so the reported target and port can change
  for names with several SVCB records.
- **A ServiceMode TargetName of `.` now resolves to the owner name** (RFC 9460
  §2.5.2). Discovery stripped the dot, left an empty `target_host`, and the
  record failed validation and was dropped without a warning. The owner is the
  name the record was found at: after a CNAME it is the CNAME target, after an
  AliasMode hop the alias target. An AliasMode record with target `.` (service
  unavailable, §2.5.1) is still not an agent.
- **Discovery picks SVCB records by protocol and SvcPriority, not RRset
  order** (#323). At an owner with one SVCB record per protocol (draft-02
  §3.1.1), the reported protocol followed the resolver's RRset rotation and
  only one protocol was ever returned. `discover()` without `name`, and with
  `name` but no `protocol`, now returns one agent per protocol at the owner,
  lowest SvcPriority first. With both `name` and `protocol`, only the record
  for that protocol is returned, or no agent if the owner has none (it used to
  return whichever record came first). An RRset holding an AliasMode record
  now ignores the ServiceMode records beside it (RFC 9460 §2.4.2).
- **`sync_index` derives an entry's protocol the way discovery does**: the
  `bap` token, then each `alpn` id, first one that is a modeled protocol. A
  marker token such as `bap=webmcp` produced `site:webmcp`, which discovery
  cannot parse, so the agent vanished from index-based discovery.

- **`dns-aid index sync` no longer writes `protocol=unknown` on real DNS
  backends.** The sync read each agent's protocol from
  `record["data"]["params"]`, which only `MockBackend` supplies; Route 53,
  Cloudflare, NS1, Cloud DNS, ddns, Akamai, BloxOne and NIOS return SVCB rdata
  as text in `record["values"]`. A sync therefore replaced a correct
  `_index._agents` entry such as `chat:mcp` with `chat:unknown`. The protocol is
  now read from the SVCB rdata (`bap`/`key65402`, then `alpn`), keeping
  `data.params` as the mock fallback (#227).

### Fixed

- **`AgentClient.invoke()` now resolves the MCP endpoint path for
  DNS-discovered agents.** SVCB records carry a host and port but no path, so
  an agent for which discovery found no path was called at the bare host and
  failed (HTTP 405, then the legacy fallback). `invoke()` now applies the same
  resolution as `call_mcp_tool` and `list_mcp_tools`: the `endpoints.mcp` path
  from `/.well-known/agent.json`, else the `/mcp` convention. Endpoints that
  already carry a path are unchanged, and signals and spans still report the
  discovered endpoint (#248).

- **`well-known` (key65409) in the draft-mk-dnsop-svcb-well-known-01 format
  is now understood** (#317). That format is a list of entries, each a
  2-octet length followed by the suffix; dns-aid read the whole value as one
  string, so a catalog pointer in it fell back to `ai-catalog.json` without a
  word. Both formats are accepted: a value is read as wk-01 only when the
  length prefixes walk it exactly, otherwise as the plain string DNS-AID
  publishes. With several suffixes the first valid one is used. A catalog
  pointer whose `well-known` is present but unusable is now skipped with a
  `catalog_pointer.well_known_malformed` warning instead of fetching the
  default filename. On agent records an invalid `well-known` no longer drops
  the whole agent; the record is kept and only its descriptor fetch skipped.


### Fixed

- **SVCB records with unsupported `mandatory` keys are now skipped**
  (RFC 9460 §8), so a publisher can fail closed, e.g. by making `cap-sha256`
  mandatory. Only that record is skipped; others in the RRset are still used.
  A record making `ech` or `dohpath` mandatory is now skipped, since neither
  is implemented. From #132 by @nicknacnic.
- Preserve the declared HTTP index protocol for flat and walkable FQDNs during
  discovery, including HTTPS entries without a caller protocol filter (#277).
  The declaration seeds the unfiltered DNS probe; an explicit caller filter
  always selects its own protocol strictly, even when absent from the index.
  DNS `bap`/`alpn` stays authoritative, so an entry
  declared `https` whose record says `alpn=mcp` is found by
  `discover(protocol="mcp")` as well as by `discover()`. An entry declaring no
  supported protocol is kept only when its DNS record names one; it is never
  guessed as MCP. Protocol evidence and endpoint come from the same selected
  SVCB/HTTPS record, without a second DNS probe. A strict DNS mismatch cannot
  turn into a matching HTTP-only fallback. Metadata provenance is unchanged.

### Fixed

- **`send_a2a_message(endpoint=..., credentials=...)` now applies the
  credentials.** With only an endpoint no discovery runs, so the call's record
  had no `auth_type` and the SDK dropped the supplied credentials silently,
  sending the request unauthenticated even when the agent card declared HTTP
  Bearer. The auth type the card declares is now carried into the call, and
  `AgentClient` logs a `sdk.credentials_ignored` warning when an explicit
  `credentials` dict is supplied for an agent with no auth type instead of
  dropping it without a trace; a `credential_provider` skipped for such an
  agent is logged at debug only. The
  card chooses only the auth type; it cannot supply a token URL or other
  handler configuration (#256).
- **A2A cards declaring an `apiKey` scheme now authenticate.** The SDK
  registry only knows `api_key`, so an apiKey card plus `{"api_key": ...}`
  failed with "Unknown auth_type: apiKey". Card scheme names are now mapped
  to the registry's (`apiKey` -> `api_key`, any-case `Bearer` -> `bearer`, for
  0.2 `authentication.schemes` too), and a card's `in: header` with a valid
  header token sets the header name. A card's `in: query` is ignored and the
  key stays in a header, so a card cannot put the caller's key into URLs and
  access logs; a caller can still choose query placement through `auth_config` on an
  `AgentClient` or `AgentRecord`. Discovered agents report `auth_type="api_key"` instead of
  `"apiKey"`, which affects the `auth_type=` discovery filter.
- **A2A 1.0 cards contribute their endpoint.** 1.0 removed the card's
  top-level `url`, so discovery and `resolve_a2a_endpoint` ignored a
  conformant card and kept the catalog or bare SVCB endpoint. The JSONRPC
  entry in `supportedInterfaces` is now used (#258). Only JSONRPC counts, since
  that is what the SDK speaks; for DNS-discovered agents only the path is
  taken and the DNS host and port are kept, and only for A2A agents, so MCP or
  HTTPS agents on the same host are untouched. 0.2/0.3 cards resolve as before,
  except that a top-level `url` whose `preferredTransport` is not JSONRPC is
  no longer used.

## [0.28.1] - 2026-08-09

### Changed

- **The MCP server now runs on both mcp 1.x and 2.x.** `mcp` 2.0.0 removed
  `mcp.server.fastmcp` outright (`FastMCP` became
  `mcp.server.mcpserver.MCPServer`), and `dns_aid/mcp/server.py` imported it
  unguarded — so an install that resolved mcp 2.x died at import, before
  `main()` ran, for both the `dns-aid-mcp` entrypoint and
  `python -m dns_aid.mcp.server`. The import now falls back to `MCPServer`, and
  because 2.x moved the streamable-HTTP options (`json_response`, `host`,
  `port`, `stateless_http`, …) off the constructor and onto
  `streamable_http_app()`, the server passes them to whichever the installed
  major expects. If neither import succeeds the error names the extra *and* the
  supported version range instead of raising a bare `ModuleNotFoundError`.
  Verified against both majors: 22 tools registered and `GET /health` returns
  200 under mcp 1.29.0 and 2.0.0 alike.
- **The SDK's MCP client reports an unsupported mcp version accurately.**
  Previously any import failure produced "Missing 'mcp' extra: install
  dns-aid[mcp]", which sent users with mcp 2.x installed to reinstall a package
  they already had. The handler now distinguishes the two cases and states the
  supported range. The `mcp` dependency stays capped below 2.0.0 because mcp 2.x
  renamed `mcp.types`' camelCase result fields to snake_case: the classes still
  import, but `CallToolResult.isError`, `CallToolResult.structuredContent`,
  `ListToolsResult.nextCursor` and `Tool.inputSchema` all raise `AttributeError`,
  and the streamable-HTTP transport changed shape. Lifting the ceiling needs a
  field-compatibility shim, tracked separately. Note the transport's
  `http_client` parameter is annotated `httpx2.AsyncClient`, but that is
  advisory — httpx2 and httpx expose identical `AsyncClient` constructor
  parameters and an httpx client is accepted, so no HTTP-layer port is required.

### Removed

- **`requirements.lock`** — deleted, superseding the 0.5.1 entry below that
  advertised it as "reproducible builds with pinned dependencies". Nothing ever
  consumed it: the Dockerfile, the Makefile and the CONTRIBUTING dev setup all
  install from `pyproject.toml`, and CI resolves either from `uv.lock` via
  `uv sync --frozen` or from the hash-pinned `.github/workflows/requirements-*.txt`.
  It was not usable as an install spec either — no hashes,
  an `-e git+https://…#egg=dns_aid` editable line, and the dev toolchain (mypy,
  ruff, radon, pip-licenses) mixed in with the runtime dependencies — because it
  was a `pip freeze` of a development virtualenv rather than a resolved lock.
  With no consumer and nothing regenerating it, it never moved: in six months
  the only edits rewrote the editable-install URL across two org renames, and
  six of its pins fell below the CVE floors `pyproject.toml` declares —
  `mcp==1.26.0` (floor `>=1.28.1`, PYSEC-2026-3483), `PyJWT==2.11.0`
  (`>=2.13.0`), `python-multipart==0.0.22` (`>=0.0.27`, CVE-2026-42561),
  `Pygments==2.19.2` (`>=2.20.0`, CVE-2026-4539), `cryptography==46.0.4`
  (`>=50.0.0`) and `urllib3==2.6.3` (`>=2.7.0`). The file
  shipped inside the PyPI sdist, so anyone who took the advertisement at face
  value and ran `pip install -r requirements.lock` got a knowingly vulnerable
  set that the weekly `pip-audit` — which audits the `uv.lock` environment —
  never inspected. `uv.lock` remains the maintained lockfile and is the one the
  OpenSSF evidence table cites for `external_dependencies` and the `build_*`
  criteria; regenerating a
  second, hand-tended pin list would have added a competing source of truth that
  drifts again the moment nobody remembers it. ([#232](https://github.com/dns-aid/dns-aid-core/issues/232))

### Fixed

- **The `mcp` dependency is capped below `2.0.0`, fixing an immediate startup crash on
  fresh installs.** `mcp` 2.0.0 removed `mcp.server.fastmcp` (`FastMCP` moved to
  `mcp.server.mcpserver.MCPServer`), so any install resolving the previously unbounded
  `mcp>=1.28.1` to 2.x died at import time with
  `ModuleNotFoundError: No module named 'mcp.server.fastmcp'` — before `main()` ran, for
  both the `dns-aid-mcp` entrypoint and `python -m dns_aid.mcp.server`. The Docker image
  resolves dependencies at build time without a lockfile, so it surfaced there as a
  container that started and immediately exited. Both the `mcp` and `all` extras now
  require `mcp>=1.28.1,<2.0.0`. The ceiling will be raised once `dns_aid/mcp/server.py`
  and `dns_aid/sdk/protocols/mcp.py` are migrated to the 2.x API.
- **`pip install dns-aid[all]` now installs everything it claims to.** The `all`
  extra restated every requirement by hand and had drifted out of sync: it was
  missing `cel-python` and `common-expression-language` (so `[all]` users got no
  CEL policy engine), `pqcrypto` (no PQC/ML-DSA signing), and `requests`, which
  arrived only transitively via `edgegrid-python` at an unconstrained version,
  silently dropping the `>=2.33.0` floor that the `cloud-dns` and
  `akamai-edgedns` extras declare. `all` is now defined by PEP 508
  self-reference — `dns-aid[cli,mcp,route53,...]` — so a dependency added to any
  extra is inherited automatically and each version floor is declared in exactly
  one place. Every user-facing extra is listed, including ones that are
  currently empty, so they stay covered once they gain dependencies.
  ([#236](https://github.com/dns-aid/dns-aid-core/issues/236))
- **`dns-aid[all]` no longer installs the development toolchain.** The previous
  hand-written `all` leaked `pytest`, `mypy`, `ruff` and `boto3-stubs` into a
  published, user-facing extra. `all` now aggregates the runtime extras only,
  which drops 39 packages from a fresh `[all]` install (114 → 75), including
  `cyclonedx-bom` and its SBOM/JSON-schema/URI-validation tree. Install
  `dns-aid[dev]` alongside it for the toolchain — `CONTRIBUTING.md`'s documented
  setup is unaffected. The CVE floors that `dev` previously carried for `[all]`
  (`urllib3>=2.7.0`, `pygments>=2.20.0`) now sit on the runtime extras that
  actually pull those packages, so `[all]` keeps them; `lxml`'s floor stays in
  `dev`, which is the only place `cyclonedx-bom` is pulled from.

  `tests/unit/test_packaging.py` guards four drift modes: a bare requirement
  restated in `all`, an extra `all` fails to reference, a name in `all` that is
  not a real extra (uv silently ignores these), and the same package declared
  with different version specifiers in two places.
- **The Docker image is now built from the committed lockfile instead of a fresh
  resolution.** The builder ran `pip wheel ".[mcp,route53,akamai-edgedns]"`,
  which resolved every dependency from its declared floor at build time with no
  lockfile and no hashes — so image contents differed between builds of the same
  commit, and an upstream major release could break the image with no change to
  this repo. That is precisely how mcp 2.0.0 shipped: the image built cleanly and
  the container then exited at import. Dependencies are now exported from
  `uv.lock` with per-artifact hashes and installed with `--require-hashes`, and
  the final stage installs with `--no-index` so nothing can be fetched outside
  the wheels the builder produced. `uv export --locked` makes a stale `uv.lock` a
  build failure rather than a silent fallback to older pins.
  ([#235](https://github.com/dns-aid/dns-aid-core/issues/235))
- **The Docker image builds again.** Both `FROM` lines pinned
  `python:3.11-slim@sha256:6ed5bff4…`, a digest no longer present on Docker Hub
  (`docker pull` → `not found`), so `docker build` failed at the first
  instruction regardless of anything else in the file. Repinned to the current
  multi-arch index digest `sha256:90744cff…`, which covers both linux/amd64 and
  linux/arm64 so the pin does not break on Apple Silicon builders.

## [0.28.0] - 2026-08-08

### Added

- **`AgentRecord.signature_status`** reports why verification reached its answer:
  `verified`, `invalid`, `unbound` (a valid signature describing a different record),
  `expired`, `no_key`, or `not_signed`. `expired` and `invalid` are both `False` but call
  for different responses — re-publish versus investigate — which a boolean cannot express.
  See `dns_aid.core.jwks.SignatureStatus`.
- **The signature outcome is now visible from every interface.** `dns-aid discover` gains a
  Signature column (shown when `--verify-signatures` or `--require-signed` is set) and emits
  `sig`, `signature_verified`, `signature_status` and `signature_algorithm` in `--json`. An
  empty result under `--require-signed` now says the agents were dropped by the trust gate
  rather than reading as "nothing published". `dns-aid publish` gains `--sig-validity`. The
  MCP `discover_agents_via_dns` tool gains `verify_signatures`, so an agent can ask for the
  status without also filtering on it, and returns `signature_verified`, `signature_status`
  and `signature_algorithm` in its agent payload; the raw JWS is deliberately omitted from
  the MCP payload and kept in CLI `--json`.
  Output for unsigned records is unchanged on every interface.
- **DNSSEC and DANE outcomes are reportable from the CLI and MCP.** `dnssec_validated` was
  never emitted by either, and `dane_verified` only when non-null, so a caller could see a
  verified signature and nothing about the two anchors beneath it. Both are now reported once
  the check has run, and `dane_verified` is emitted even when null, because null is the
  meaningful answer: without a DNSSEC-validated chain a TLSA match is demoted to unknown
  (RFC 6698 section 10.1), and omitting it made a demotion look like no TLSA record at all.
  The CLI renders an unvalidated DNSSEC result as `unvalidated`, not `no`. The flag follows
  the AD bit, which a non-validating resolver never sets, so `no` asserted that a zone was
  unsigned when the more common cause is the caller's own resolver.
- **`--require-signed` no longer cancels out DNSSEC.** JWS verification used to be skipped
  for a DNSSEC-validated record, and the trust gate treated that skip as a failure, so asking
  for both of the strongest guarantees at once returned zero agents. `verify_signatures` now
  always verifies, and the gate requires a real verified JWS. The skip is gone rather than
  whitelisted: DNSSEC here is the AD flag with no chain validation, so accepting a skip as
  proof would let an attacker who can forge answers for an unsigned zone set AD=1, attach any
  `sig`, and pass `require_signed` with no cryptography performed. Cost is one JWKS fetch per
  zone (cached), not one per agent. A record with no signature at all is still not "signed"
  (use `min_dnssec` to filter on the DNS chain).
- **Diagnostics moved from stdout to stderr.** `configure_logging()` sent structlog output to
  stdout while sending stdlib logging to stderr, so `discover --json` emitted log lines ahead
  of the document and piping it to a parser failed on the first byte. BREAKING for embedders
  who capture stdout: pass `configure_logging(stream=...)`, or set `DNS_AID_LOG_STREAM=stdout`
  to restore the old behaviour.
- **`RecordPayload.from_agent_record(ttl_seconds=)` is deprecated in favour of
  `validity_seconds=`.** BREAKING for callers passing it positionally. The old keyword still
  works and warns, is removed in 0.30.0, and passing both now raises `TypeError` rather than
  letting the deprecated name win silently. Signature validity is independent of the DNS TTL.
- **The record signature now covers every DNS-AID SvcParam, not just the endpoint tuple.** A
  new optional `svcb` claim binds `cap`, `cap-sha256`, `bap`, `policy`, `realm`,
  `connect-class`, `connect-meta`, `enroll-uri` and `well-known`. Without it a genuine
  signature could be replayed onto a record whose capability pointer and digest had been
  swapped, and still report `verified`. Records signed before the claim existed keep
  verifying and report the new `signature_covers_params` field as `False`; the claim is
  omitted rather than nulled so their payloads serialise byte-identically. Opt in to refusing
  reduced coverage with `require_signed_params=True`, planned to become the default in 0.30.0.
- **DANE now authenticates the TLSA RRset itself** (RFC 6698 Section 4.1) instead of relying
  solely on the agent's SVCB owner name, which is a different zone whenever the target is
  off-zone. Both checks are applied: the first proves the pin was not forged, the second that
  the name dialled was not. The endpoint dial is also SSRF-guarded, matching every other
  network sink in the package.
- **TLSA usages 0 and 2 are now reported as unevaluable (`null`) rather than compared against
  the end-entity certificate** (RFC 7671 Section 5.1). Deployments publishing only `2 1 1`
  where the trust anchor is the leaf move from `dane_verified: true` to `null`; publish an
  additional `3 1 1` association to keep a definite verdict.
- **DANE runs concurrently** (up to 8 at a time) under a 60s aggregate budget, so a wide zone
  cannot outlive the MCP server's per-call cap. Endpoints not reached keep `dane_verified:
  null` and the cap is logged rather than passing silently.
- **An unmatched `kid` whose signature is rejected by every key the publisher serves now
  reports `invalid` rather than `no_key`.** `no_key` is reserved for "nothing could be
  checked". Consumers alerting on `invalid` will see new alerts. The verdict no longer depends
  on whether a network refetch succeeded, which an attacker could influence.
- **`--sig-validity` without `--sign` now exits 1** instead of being accepted and ignored.
- **BEHAVIOR NOTE: every signature published today now reports
  `verified_endpoint_only` rather than `verified`.** The `signature_status`
  values are `verified`, `verified_endpoint_only`, `expired`, `invalid`,
  `unbound`, `no_key`, `not_signed`, `not_checked` and `skipped_dnssec`. Two are
  new. `verified_endpoint_only` means the signature verified but covers only
  fqdn/target/port/alpn -- cap, cap-sha256, policy, realm and well-known are not
  attested, which is true of every record signed before the `svcb` claim
  existed. `not_checked` means verification was requested but the aggregate
  budget expired first. A consumer matching `signature_status == "verified"`
  will reject records it previously accepted; `signature_verified is True` is
  unchanged, and `require_signed` is unaffected. Publishers should re-sign.
- **DANE probes are restricted to ports 443, 853 and 8443**, overridable with
  `DNS_AID_DANE_ALLOWED_PORTS` (a comma-separated list, or `any`). target and
  port come off a forgeable record, so an unrestricted probe was a port scanner
  attributed to every consumer. The reachability probes are deliberately NOT
  restricted, because there a refusal would report a healthy agent on 8080 as
  unreachable.
- **Non-public addresses are now rejected by an allow-list rather than an
  enumeration.** This newly blocks RFC 6598 shared address space
  (`100.64.0.0/10` -- Tailscale, carrier NAT, some Kubernetes fabrics),
  multicast, `240/4` and `0.0.0.0`, and resolves NAT64 (RFC 6052) and 6to4
  addresses to the destination they actually reach before the check. If you
  discover agents on CGNAT addresses, set `DNS_AID_FETCH_ALLOWLIST`.
- **Every guarded fetch now dials the address that was vetted**, carrying the
  original name in SNI and the `Host` header. Validating a name and then
  connecting to it resolved twice and checked only the first, so a one-second
  TTL could move the destination in between.
- **A TLSA RRset larger than 32 usable associations is truncated**, and the
  dropped records count as unevaluated -- so a very large RRset softens the
  verdict to `null` rather than producing a definite mismatch.
- **DANE and signature verification run concurrently under aggregate budgets**
  (8 / 60s and 16 / 45s). Endpoints not reached keep `dane_verified: null`;
  records not verified report `not_checked`.
- **The JWKS fetch is single-flighted per zone and negatively cached for 30s**,
  so one unreachable key host costs one timeout per zone rather than one per
  agent, and cache keys are normalised for case and trailing dot.
- **A JWKS key-set change is reported.** Advisory only; it never refuses a
  signature.
- **A2A agent cards at protocol version 0.3 are parsed, not just 0.2.** 0.3
  restructured the card and a 0.2-only reader dropped all of it into untyped
  metadata. Now typed: `protocolVersion`, `preferredTransport` and the interface
  list (so a caller can tell JSONRPC from gRPC), `capabilities`, `signatures`,
  `iconUrl`, `documentationUrl`, and per-skill `examples` and
  `securityRequirements`. Authentication is read from the 0.3 `securitySchemes`
  map in both shapes seen in the wild -- OpenAPI style with a `type`, and the
  proto-derived style with an `oauth2SecurityScheme`-style key -- so `auth_type`
  is now populated for cards that carry no legacy `authentication` object. Where
  a card carries both, the 0.3 map wins. The interface list is read under the 0.3
  name `additionalInterfaces` and the 1.0 name `supportedInterfaces`, and the
  extended-card flag is recognised whether it sits at the top level (0.3) or
  under `capabilities` (1.0), because real cards carry either. 0.2 cards parse
  exactly as before, and absent 0.3 fields read as absent rather than empty.
- **`AgentRecord.signature_expires_at`** exposes when a verified signature lapses. Verification
  is binary right up to the moment it flips to expired, so the remaining window was the one
  signal nobody had. The CLI shows the days left and turns amber inside two weeks.
- **`AgentRecord.dnssec_signed` separates an unsigned zone from a non-validating resolver.**
  `dnssec_validated=False` could not distinguish "the zone owner never signed" from "the zone
  is signed and your resolver will not validate it", which have opposite owners and opposite
  fixes. RRSIG presence is now recorded from the response the DNSSEC check already fetches
  (the DO bit is set, so no extra query), and the CLI reports `unvalidated (signed; resolver)`
  or `unvalidated (zone unsigned)`. **Diagnostic only** — an attacker who can spoof an answer
  can spoof an RRSIG beside it, so only `dnssec_validated` may inform a trust decision, and
  `require_dnssec` / `min_dnssec` are unaffected.
- **Key rollovers can overlap.** `sign_record(..., kid=...)` publishes a key identifier in
  the JWS protected header, verification selects the matching key from the JWKS, and
  `export_jwks_multi()` emits several keys in one document so the outgoing and incoming
  keys coexist while records are re-signed. A signature naming a key absent from the cached
  document triggers at most one forced refresh per domain per cache window, so a key rolled
  in mid-cache-window is picked up without waiting for `JWKS_CACHE_TTL`. Because `kid` comes
  off an unauthenticated DNS record the budget is keyed by domain rather than by `kid`; the
  cost is that a bogus `kid` may delay a genuine rollover by up to one window, which is
  bounded and self-healing. The refetch bypasses the cache rather than evicting it, so one
  unmatched `kid` no longer degrades concurrent lookups for the same domain. Signatures published without a
  `kid` still verify against the whole key set, and the header is byte-identical to before
  when no `kid` is supplied. A `kid` is reachable from the publishing side via
  `publish(sig_kid=...)` and `dns-aid publish --sig-kid`; without those nothing this project
  emitted could carry one, so the selection and refresh machinery was unreachable end to end
  and a staged rollover was not actually achievable.

- **Signature validity constants moved to `dns_aid.core.sig_validity`.** The default lived
  in `jwks` and the bounds in `publisher`, so `publisher` imported `jwks` at module scope to
  re-export one integer — pulling the whole `cryptography` backend into every import of the
  publish path, including CLI startup and MCP server boot, whether or not anything would be
  signed. Both modules re-export the names, so existing imports are unaffected.

- **Cloudflare backend now writes DNS-AID private-use SVCB keys natively.** Verified
  against the Cloudflare API v4 that SVCB `data.value` accepts RFC 9460 generic
  private-use SvcParamKeys (`key65280`–`key65534`), so `CloudflareBackend` sets
  `supports_private_svcb_keys = True`. DNS-AID custom params (cap, cap-sha256, bap,
  policy, realm, … → `key65400`–`key65409`) are written directly to the SVCB record
  instead of being demoted to TXT, matching the NS1 and NIOS backends.

### Changed

- **The JWKS document is fetched from `https://dns-aid.<zone>/.well-known/dns-aid-jwks.json`**,
  derived from the record's own publishing zone rather than the name passed to `discover()`.
  The previous zone-apex location remains supported as a deprecated fallback, so existing
  deployments continue to verify (with a warning). Two reasons: a zone that exists only to
  carry agent records has no web presence at its apex, and a `dns-aid.` host — unlike an
  apex — may be `CNAME`d to a gateway, CDN, or bucket. The location is derived rather than
  advertised in the record because this path runs when the DNS answer is unauthenticated,
  so a pointer could be forged alongside the record it is meant to authenticate. Same shape
  as MTA-STS (RFC 8461 §3.1).
  *Migration:* publishers should serve the document at `dns-aid.<zone>`; the apex location
  costs one extra failed lookup per verification until they do.

### Fixed

- **SSRF address pinning no longer discards the multi-address fallback.** `validate_fetch_url`
  range-checks every address a name resolves to, but recorded only the first for dialling —
  and `getaddrinfo(AF_UNSPEC)` applies no `AI_ADDRCONFIG`, so a dual-stack host returns its
  AAAA first even on a client with no IPv6 route. Pinning that one literal turned a routine
  deployment into a hard failure where httpcore had previously tried each address in turn:
  fetching a JWKS from an IPv4-only container failed on the v6 address instead of falling
  through to the A record, and every agent in the zone came back `signature_status='no_key'`.
  Same exposure for any multi-homed host whose first address is transiently down. Every
  vetted address is now recorded in resolution order and tried in turn by `safe_fetch_bytes`,
  the DANE certificate dial and the reachability probe. Only a transport failure advances to
  the next address — a non-200, an oversized body or a TLS rejection is the peer's real answer.
  The security property is unchanged: one bad address in the set still fails the whole URL,
  so the fallback cannot be used to reach an internal destination.
- **`publish(sign=True)` signs the record as published, not the arguments it was built
  from.** `AgentRecord` normalises several fields on the way in — `connect_class` is
  lower-cased, `target_host` loses a trailing dot — so signing the raw keyword arguments
  signed one value and published another. The `svcb` digests differed, `payload_matches`
  went False, and a publisher's own genuine record verified as `unbound`: the status
  documented to consumers as a lifted signature pasted onto a spoofed record. Publishing
  `connect_class="Direct"` was enough to trigger it. The payload now reads the constructed
  record through `params_from_record` — the same reader the verifier uses — so the two
  sides cannot drift again. An empty parameter also signs as absent, because
  `SvcbRecord.to_params()` tests for truthiness and so cannot put one on the wire.
- **The per-zone JWKS lock is no longer shared across event loops.** An `asyncio.Lock`
  binds to the loop that first contends on it and refuses to be awaited from any other,
  and the MCP server runs every tool call under its own `asyncio.run()`. The second
  contended fetch for a zone raised `RuntimeError: bound to a different event loop`, which
  `_verify_one` recorded as `signature_status='no_key'` — so every agent in that zone
  silently reported unverified and `require_signed=True` returned nothing from then on.
  The locks are now keyed by running loop, weakly, so a finished loop takes its locks with
  it. A held lock is also never evicted, which previously let two coroutines fetch the same
  document concurrently.
- **`--require-signed` no longer suppresses the DNSSEC verdict it computed.** `discover()`
  turns `require_signed` into `verify_signatures` internally, so the check runs; the CLI
  and MCP reporting surfaces evaluated the gate with the caller's value instead of the
  effective one and omitted `dnssec_validated` from JSON while hiding the table column.
  A check that ran and produced an answer was reported as "not checked".
- **DANE advisory mode no longer requires a validating resolver.** The AD-flag gate on the
  TLSA RRset was applied before the advisory branch, so a correctly DANE-configured host
  behind a non-validating resolver reported the same `None` as a host publishing no TLSA
  at all. Advisory mode answers "is DANE configured", not "does this certificate match",
  so the gate now sits on the certificate-matching path where the trust decision is made.
- **IPv6 literals are bracketed before going into a probe URL.** `_check_endpoint` and the
  HSTS probe interpolated a bare vetted address, producing
  `https://2606:4700::6810:85e5:443/health`, which httpx rejects — so `dns-aid verify`
  reported every healthy IPv6-only agent as unreachable.
- **A2A card `security` requirements survive parsing again.** `security` and
  `securityRequirements` were added to `known_keys` without a field to land in, so they
  were filtered out of `metadata` and dropped entirely, where previously they survived as
  raw metadata. Both spellings are now parsed into `A2AAgentCard.security_requirements`,
  and `A2ASkill` reads the schema's `security` spelling rather than only the draft's. The
  0.2/0.3 authentication merge also keeps a credentials URL derived from `securitySchemes`
  instead of discarding it — the guard skipped the merge in exactly the case it was
  written to preserve.
- **The `sig` SvcParam (`key65405`) is now read off DNS records.** It was parsed out of
  the SVCB correctly and then discarded: the extraction below the parser handled nine of
  the ten keys in `DNS_AID_KEY_MAP` and omitted `sig`, so `AgentRecord.sig` was always
  `None` on the DNS discovery path, JWS verification never executed, and
  `require_signed=True` returned no agents regardless of what had been published.
  `publish --sign` wrote a signature no consumer could read back. A completeness test now
  asserts every key in the map reaches a field on a discovered record.
  *Behavior note:* `require_signed=True` now returns verified agents where it previously
  returned an empty result.
- **JWS signature validity is no longer derived from the DNS record TTL.** The publisher
  passed `ttl` straight into the JWS `exp`, so a signature expired at the resolver
  cache-refresh interval — one hour with the default TTL, thirty seconds at the floor —
  while the record itself remained in DNS indefinitely. The relationship was inverted from
  intent: the shorter the TTL chosen for fast propagation, the faster signatures broke.
  Validity is now set by `publish(sig_validity_seconds=...)`, default 90 days, bounded to
  1 hour–13 months. **Records signed by earlier versions should be re-published.**
- **DANE verification tries every association in the TLSA RRset.** `_check_dane` returned
  on the first association it examined, so an RRset with more than one record was decided
  by RRset order. Because a certificate rollover is staged by publishing the outgoing and
  incoming pins together (RFC 7671 §8.1) and a certificate is valid if it matches any
  association (RFC 6698; RFC 7671 §5.1), rollovers could not overlap. The failure was
  closed — a valid certificate rejected, never an invalid one accepted. A non-match now
  advances to the next association and `False` is returned only after all were compared.
- **An unverifiable result is no longer reported as a failed one.** A JWKS that could not
  be fetched, and a TLSA association whose comparison raised, both returned `False` —
  presenting a CDN blip or connection reset as a forged signature or a failed certificate
  binding. Both now return `None` (unknown). `require_signed=True` remains fail-closed: it
  requires `is True`, so `None` is still rejected.
  *Behavior note:* `AgentRecord.signature_verified` may now be `None` where it was
  previously `False`. Consumers testing `is True` are unaffected; consumers testing
  `== False` to mean "rejected" should migrate to `signature_status`.


- **Cloudflare TXT records now write each value as its own RFC 1035 `<character-string>`**
  (quoted, with escaping) instead of space-joining all values into a single string.
  The discoverer iterates character-strings individually, so the previous join
  corrupted capability parsing and any value containing a space. Read paths parse the
  presentation-format `content` back into a list. Like the Route 53 backend's
  per-value quoting, but additionally escaping embedded quotes and backslashes.
  The read path uses a DNS master-file tokenizer (not `shlex`): it splits
  quoted/bare `<character-string>` tokens, decodes `\DDD` decimal octet escapes
  (how Cloudflare returns non-ASCII) back to UTF-8, and never raises on malformed
  input — fixing a bare apostrophe dumping the whole value back as one string and
  non-ASCII values reading back mangled.
  *Migration note:* TXT records written by the previous Cloudflare backend (unquoted,
  space-joined) now read back split on whitespace. For `key=value` tokens this is the
  correct recovery, but a single legacy value that legitimately contained spaces
  (e.g. a free-text description) will read back fragmented until it is re-published.
- **Cloudflare record writes converge under concurrent-publish races.** A shared
  `_write_record` helper treats Cloudflare error 81058 ("identical record already
  exists") as idempotent success **only on a POST**, and recreates via POST when a
  PUT 404s because the record was deleted between lookup and update. An 81058 on a
  PUT now raises: Cloudflare allows multiple records at one name, so a PUT colliding
  with a *different* record there does not apply the update, and reporting success
  would falsely claim the write took effect.
- **Cloudflare API traffic honours rate limits.** All requests route through a shared
  `_request` helper that retries on HTTP 429 (and on a 200 body carrying a rate-limit
  error), honouring the `Retry-After` header when present and otherwise backing off
  exponentially, so reads, writes, and deletes all handle throttling uniformly.
- **`CloudflareBackend.get_record` no longer masks auth/network/server errors as
  "record not found."** Only an empty result set means not-found; other errors
  propagate so reconciliation cannot silently recreate or overwrite records.
- **`Route53Backend.get_record` and `NS1Backend.get_record` no longer mask
  auth/network/server errors as "record not found."** Both previously caught all
  errors and returned `None` — the same value returned for a genuinely absent
  record — so a transient failure was indistinguishable from absence. That defeats
  the masked-failure guard in `publisher._unpublish` (which probes existence with
  `get_record` before deleting), and could let an unpublish report success while
  the agent's records are still live in DNS. Now only the real not-found signal
  (an empty result set for Route 53, a `404` for NS1) returns `None`; every other
  error propagates — the same "only the real not-found signal returns None"
  contract used by `CloudflareBackend.get_record`.

## [0.27.0] - 2026-07-22

### Added

- **Akamai Edge DNS backend** (`akamai-edgedns`). New DNS backend using the
  Akamai Config DNS API v2 with EdgeGrid authentication (`edgegrid-python`).
  Supports private-use SVCB keys natively (`supports_private_svcb_keys = True`),
  so all DNS-AID custom SvcParams are written directly on the SVCB record without TXT demotion.
  Install: `pip install dns-aid[akamai-edgedns]`.

### Fixed

- **Akamai Edge DNS backend hardening** — concurrency, injection, and pagination
  fixes surfaced by live stress-testing against a real Edge DNS zone:
  - *Concurrent publishes no longer fail.* Akamai serializes modifications per
    zone; overlapping writes return `409 concurrentZoneModification` ("Please
    try your request again"), which the backend previously misread as
    "record exists" and converted to a `PUT` that then failed with
    `400 does not exist`. A live 12-way concurrent publish succeeded for only
    1 of 12 agents. Writes are now serialized per zone with an `asyncio.Lock`
    (removing self-inflicted contention) and transient zone-lock 409s are
    retried with exponential backoff + jitter — Akamai's prescribed handling.
    The same 12-way stress now lands 12/12 with zero errors. The POST→PUT
    upsert convergence is scoped to single-record (`/names/…`) paths so a 409
    on the bulk `/recordsets` endpoint can never auto-convert to a `PUT`
    there, which would replace the entire zone's record sets.
  - *TXT and SVCB rdata are escaped per RFC 1035.* A `"` or `\` in a TXT value
    or SvcParam value previously broke out of the presentation-format quoting
    and could inject extra character-strings/SvcParams into the record (or
    corrupt the publish). Values are now backslash-escaped on write and
    unescaped on read-back.
  - *Pagination no longer silently truncates.* When a list response omitted
    pagination metadata, `totalElements` defaulted to `0` and `list_records`/
    `list_zones` stopped after the first 100 entries. The API's count is still
    authoritative when present; a short page terminates otherwise.
  - URL path segments are percent-encoded (defense-in-depth for direct
    callers), and retry jitter uses `SystemRandom`.

### Security

- **Bumped `mcp` to `>=1.28.1`** — `mcp 1.26.0` carried CVE-2026-52870 and
  CVE-2026-52869 (both fixed in 1.27.2) and CVE-2026-59950 (fixed in 1.28.1),
  which had kept the Dependency Audit gate red.

## [0.26.7] - 2026-07-08

### Fixed

- **Concurrent SSRF validations to the same host could be spuriously blocked under
  load** — a regression surfaced by the 0.26.6 concurrency fix. `validate_fetch_url_async`
  offloaded the blocking `getaddrinfo` via `asyncio.to_thread`, which shares the event
  loop's default thread pool (`min(32, cpu+4)` workers) with all other offloaded work.
  On a low-core host a wide discovery fan-out (e.g. 8 ARD capability-document fetches)
  queued the excess validations, and the queue wait counted against the 3s timeout —
  so the last-queued URLs timed out and surfaced as `UnsafeURLError` ("blocked by SSRF
  protection"), even though they resolve to the same public host as their siblings.
  Failed safe (the affected agents fell back to catalog-level data), but noisy and
  wrong. SSRF resolution now runs on a **dedicated, generously-sized thread pool**
  (32 workers, override with `DNS_AID_SSRF_RESOLVER_THREADS`) so concurrent validations
  don't queue behind each other, and the per-call timeout is raised to 5s for headroom
  against a slow-but-legitimate resolver (e.g. an AF_UNSPEC A+AAAA lookup with a slow
  IPv6 leg). SSRF policy is unchanged.

## [0.26.6] - 2026-07-08

### Fixed

- **A blocking `socket.getaddrinfo` in `validate_fetch_url` froze the event loop,
  silently serializing concurrent SSRF-validated fetches.** The SSRF IP check is a
  synchronous, un-timed `getaddrinfo`; called directly from the async fetch paths it
  stalled the single-threaded event loop for each resolution, turning `asyncio.gather`
  fan-outs (ARD capability-document dereference, agent-card / JWKS / policy-document /
  OAuth-discovery fetches) into an accidental serial queue — e.g. an 8-agent ARD
  catalog spent ~16s resolving one host after another that a real concurrent fan-out
  finishes in ~3s. The seven direct async callers now offload validation through a new
  `validate_fetch_url_async` (worker thread + bounded timeout); `catalog_pointer` —
  which already offloaded inline — is refactored onto the same helper. SSRF policy is
  unchanged (public passes; private / loopback / link-local / reserved / timeout fail
  closed). The synchronous `validate_fetch_url` is retained unchanged for sync callers.

## [0.26.5] - 2026-07-08

### Added

- **`trust_dnssec_pointers` is now exposed on the CLI (`--trust-dnssec-pointers`) and
  the MCP `discover_agents_via_dns` tool**, closing a parity gap where the opt-in to
  follow a DNSSEC-validated off-domain ARD catalog pointer was reachable only from the
  SDK. All discovery trust controls — `require_dnssec`, `min_dnssec`, `verify_dane`,
  and `trust_dnssec_pointers` — now have full SDK / CLI / MCP parity. (Off by default;
  the pointer AD flag is only trustworthy with a validating resolver over a secure
  path, and following it redirects discovery to a foreign host.)

## [0.26.4] - 2026-07-07

### Security

- **DANE/TLSA certificate matching now honors the TLSA `usage` field (RFC 6698).**
  `_match_dane_cert` previously always opened the endpoint with a PKIX-verifying
  TLS context, so DANE-TA(2) / DANE-EE(3) associations — whose certificates are
  self-signed or privately issued by design — failed the TLS handshake before the
  certificate could be compared, silently yielding a mismatch. Usages 2/3 now
  retrieve the peer certificate without PKIX/hostname enforcement and rely on the
  DNSSEC-anchored TLSA digest as the trust anchor; usages 0/1 (PKIX-TA/PKIX-EE)
  still additionally require PKIX + hostname validity.

### Fixed

- **`min_dnssec` no longer silently drops every ARD / HTTP-index agent.** DNSSEC
  (`require_dnssec` / `min_dnssec`) is a property of the pure-DNS plane (agents
  resolved from a DNS SVCB record). ARD / HTTP-index agents have no DNS SVCB owner
  name to validate — their trust basis is `catalog_trust` — but the `min_dnssec`
  filter matched on `dnssec_validated`, which is never set for them, so
  `discover(..., min_dnssec=True)` returned an empty list against an all-ARD
  catalog. ARD / HTTP-index agents (`endpoint_source` in `CATALOG_ENDPOINT_SOURCES`:
  `ard_card`, `ard_inline`, `http_index`, `http_index_fallback`) are now exempt from
  `min_dnssec` / `require_dnssec` — passed through rather than DNSSEC-failed — while
  every other source (a real DNS SVCB record, or an explicit `direct` / `directory`
  endpoint) must still present a DNSSEC-validated response (fail-safe). `min_dnssec`
  also now actually triggers the DNSSEC check: previously it was gated behind
  `require_dnssec`, so `min_dnssec=True` alone never stamped `dnssec_validated` and
  dropped *every* agent, DNS-plane included.
- **`require_dnssec=True` no longer raises `DNSSECError` for a working ARD catalog.**
  For the same reason, an ARD-only discovery under `require_dnssec=True` previously
  raised because the (never-validated) ARD agents were treated as DNSSEC failures.
  DNSSEC enforcement is now scoped to DNS-plane agents; a mixed result raises only
  when a genuine DNS-SVCB agent is unauthenticated.
- **`cryptography` is now a core dependency, not a `[jws]` extra.** JWS signature
  verification (`verify_signatures=True`) is the default off-domain ARD trust anchor
  and imports `cryptography` at module load, so a base `pip install dns-aid` raised
  `ImportError` the moment signatures were verified. `cryptography` moved into core
  `dependencies`; the `[jws]` extra is retained as a compatibility alias.

### Added

- `discover(..., verify_dane=False)` — opt-in DANE/TLSA endpoint-certificate
  verification for resolved agents, available across the SDK, the CLI
  (`--verify-dane`), and the MCP `discover_agents_via_dns` tool. Defense-in-depth on
  the endpoint that does NOT change the catalog/pointer trust decision; a positive
  result is demoted to unknown unless the agent's DNS response was DNSSEC-validated
  (DANE without DNSSEC carries no integrity guarantee, RFC 6698 §10.1), so pair it
  with `require_dnssec` / `min_dnssec`.
- `AgentRecord.dane_verified` (`bool | None`) surfaces the per-agent DANE result;
  emitted in CLI `--json` and MCP discover output only when not `None`, keeping
  legacy / pure-DNS output byte-identical.
- The `verify` command and the `verify_agent_dns` MCP tool now surface
  `dnssec_note`, `dnssec_detail`, and `dane_note`, making the AD-flag basis of the
  DNSSEC verdict and the DANE result/demotion explicit.
- **`require_dnssec` is now exposed on the CLI (`--require-dnssec`) and the MCP
  `discover_agents_via_dns` tool**, closing a pre-existing gap where DNSSEC
  enforcement was reachable only from the SDK. `require_dnssec`, `min_dnssec`, and
  `verify_dane` now have full SDK / CLI / MCP parity.

## [0.26.3] - 2026-07-07

### Security

- **Off-domain ARD catalog pointers are no longer followed unauthenticated.**
  A `_catalog._agents` / `_index._agents` DNS pointer whose target is on a
  *different* domain than the one queried is now trusted only when the catalog's
  records are JWS-signed against the queried domain's JWKS (`verify_signatures=True`)
  — the default, resolver-independent off-domain anchor — or, opt-in via
  `trust_dnssec_pointers=True`, when the pointer record is DNSSEC-validated (the
  library's canonical `_check_dnssec`; trustworthy only with a validating resolver
  over a secure path).
  Otherwise the off-domain target is ignored and discovery falls back to the
  queried domain's own TLS-bound `/.well-known/ai-catalog.json`. This prevents a
  spoofed or injected pointer from redirecting discovery to a forged off-domain
  catalog. **Catalogs served on the queried domain (or a subdomain) are
  unaffected** — TLS already binds them to the domain, and DNSSEC is never
  required. An off-domain catalog followed under `verify_signatures` has its JWS
  signature as its *only* trust anchor, so records that do not verify are dropped
  automatically (regardless of `require_signed`).
- The ARD `ard_trust_foreign_publisher` warning now anchors on the host that
  actually served the catalog over TLS (not the queried domain), so it fires
  correctly on the DNS-pointer path — where it was previously a no-op.

### Fixed

- **A valid-but-empty catalog source no longer shadows a real catalog.** The
  HTTP-index fallback cascade stopped on the first source that returned HTTP 200
  even when it parsed to zero agents (`[] is not None`), so a stale/empty pointer
  or an empty legacy index silently suppressed a good `ai-catalog.json` further
  down the cascade. The cascade now returns the first *non-empty* source and
  yields an empty result only when every responding source is empty.

### Added

- `AgentRecord.catalog_trust` surfaces the trust basis by which an ARD /
  HTTP-index catalog was served: `tls_domain`, `dnssec`, or `jws`.
- `discover(..., trust_dnssec_pointers=False)` — opt-in to following an off-domain
  ARD catalog pointer that is DNSSEC-validated. Off by default; JWS
  (`verify_signatures`) is the default resolver-independent off-domain anchor.

## [0.26.2] - 2026-07-06

### Fixed

- **ARD entry resolution now follows the spec's identity/location separation.**
  Per ARD §4.2.1 an entry's `identifier` (`urn:air:…`) is an abstract, stable
  name — *not* a network locator — and per §3.4 the agent's card is carried by
  exactly one of `url` (fetch) or `data` (inline). Discovery previously
  synthesized `{name}.{domain}` from the identifier and preferred a DNS SVCB
  lookup for it, which (a) conflated identity with location against §4.2.1 and
  (b) could overwrite a real endpoint with the card-locator URL when a domain
  published both flat DNS records and an ARD catalog. ARD entries are now
  resolved purely from their card: inline `data` (`endpoint_source="ard_inline"`)
  or a dereferenced `url` (`endpoint_source="ard_card"`). The identifier is never
  turned into a DNS query. DNS-AID's authoritative per-agent DNS discovery is
  unchanged and remains the separate pure-DNS plane (`discover(domain)` over
  SVCB records).

### Added

- Inline agent cards (ARD `data`) are now dereferenced (previously dropped);
  new `endpoint_source="ard_inline"`.

## [0.26.1] - 2026-07-06

### Added

- **`unpublish_catalog_pointer` — remove an ARD catalog DNS pointer.** The
  inverse of `publish_catalog_pointer`, available across all three interfaces:
  the library `unpublish_catalog_pointer(domain, ...)`, the CLI
  `dns-aid index unpublish-catalog <domain>`, and the MCP
  `unpublish_catalog_pointer` tool. Deletes the SVCB records under
  `_catalog._agents.{domain}` and `_index._agents.{domain}` (`--catalog-only`
  to leave the latter). Only the SVCB pointer is removed — any TXT at
  `_index._agents` (org-index listing) is left intact. Idempotent: missing
  records are a no-op.

## [0.26.0] - 2026-07-06

### Added

- **ARD ai-catalog discovery support.** HTTP-index discovery now auto-detects
  [ARD (Agentic Resource Discovery)](https://agenticresourcediscovery.org/spec/)
  ai-catalog manifests (`specVersion: "1.0"` + `entries[]`) alongside the
  legacy keyed-object index format, with zero new flags — the library
  `discover(..., use_http_index=True)`, the CLI `--use-http-index` option and
  the MCP `discover_agents_via_dns` tool all inherit it transparently:
  - The ARD well-known location `https://{domain}/.well-known/ai-catalog.json`
    is probed after the existing index endpoints (legacy precedence preserved).
  - ARD `CatalogEntry` objects with MCP/A2A card artifact types map into the
    existing discovery pipeline; agent name derives from the `urn:air:`
    identifier's terminal segment and protocol from the artifact media type.
  - Entry `trustManifest` data (publisher identity, SOC 2 / ISO 27001 / GDPR
    attestations, provenance links, detached signature) is preserved on the
    new `AgentRecord.trust_manifest` field via the new `TrustManifest`,
    `TrustAttestation`, `ProvenanceLink` and `TrustSchema` models —
    pass-through of published claims, never verified by dns-aid.
  - New `capability_source` value `ard_catalog` marks ARD-sourced records.
  - Inline nested catalogs recurse to depth 3 under the shared 500-agent
    budget; registry entries (`application/ai-registry+json`), non-agent
    artifacts and URL-referenced sub-catalogs are skipped with structured
    log reasons; the existing 1 MB streaming size cap applies unchanged.
  - Tolerant parsing per verified spec discrepancies: `attestations[].mediaType`
    optional on read, unknown entry fields ignored, `representativeQueries`
    count not enforced.

- **ARD catalog DNS pointer (host-anywhere discovery).** A domain can advertise
  *where* its ARD catalog lives via SVCB records under two DNS-SD labels —
  `_catalog._agents.{domain}` (ARD §6.1) and `_index._agents.{domain}`
  (DNS-AID draft-02 §3.2, whose index format the draft leaves open). Discovery
  resolves the pointer first and fetches the catalog there, so the catalog can
  be hosted anywhere (a dedicated host, a CDN, an S3 bucket, or a different
  domain) and DNS becomes the authoritative, DNSSEC-signable source for its
  location. Publish via the library `publish_catalog_pointer`, the CLI
  `dns-aid index publish-catalog <domain> <catalog-host>`, or the MCP
  `publish_catalog_pointer` tool (dual-label by default; `--catalog-only` /
  `--force-index` to control the `_index` label; optional RFC 9460
  `ipv4hint`/`ipv6hint` for fixed-IP origins). Fully opt-in: a domain with no
  pointer sees no change, and pure-DNS discovery never touches it.
- **ARD agent-card dereferencing.** For a catalog agent resolved from catalog
  data (no authoritative DNS record), discovery now fetches the entry's
  referenced card (A2A agent card / MCP server card) and applies its **real**
  service endpoint, skills/tools → capabilities, and auth — so ARD-discovered
  agents are as complete as DNS-discovered ones (new `endpoint_source`
  `ard_card`; `capability_source` becomes `agent_card`). The card fetch is
  SSRF-validated, size-capped, and refuses redirects; a card that can't be
  fetched leaves the agent with its catalog-level data. CLI `discover --json`
  now includes `endpoint_source` (parity with the MCP tool).

### Security

- ARD parsing introduces no new network calls: URL-referenced nested catalogs
  are never fetched from the parse path, recursion depth is bounded, and the
  agent-count budget is shared across nesting levels so nested floods cannot
  amplify discovery fan-out.
- **Trust-identity alignment checks (warning-only).** Two structured signals
  guard against catalog impersonation (manifests are still passed through —
  they are unverified published claims): `http_index.ard_trust_identity_mismatch`
  when a manifest's identity domain (SPIFFE / did:web / HTTPS, extracted via
  URL host parsing that is immune to userinfo spoofing like
  `spiffe://acme.com:1@evil.com`) does not align with the entry URN's publisher
  domain; and `http_index.ard_trust_foreign_publisher` when the URN publisher
  does not align with the domain that actually served the catalog over TLS —
  the true impersonation signal (a catalog on `evil.com` asserting an
  `acme.com` agent), advisory because it may also be legitimate cross-publisher
  federation.
- **Untrusted-input hardening for production.** Total entries visited per
  catalog are capped (`_MAX_ARD_ENTRIES`, shared across nesting) so a document
  of thousands of invalid/registry entries cannot amplify work; per-entry skip
  reasons are aggregated into a single `http_index.ard_entries_skipped` summary
  (not one log line per bad entry); logged identifiers are length-bounded and
  newline-escaped (no log injection/flooding); per-entry `capabilities[]` /
  `representativeQueries[]` arrays and free-text strings are length-capped
  (defense-in-depth beyond the 1 MB document cap); and a malformed port in an
  artifact URL (`https://h:notaport/x`) is a clean per-entry skip-with-warning
  rather than a silently dropped agent.
- **Catalog-pointer resolution is SSRF-guarded.** A pointer's SVCB target is
  attacker-influenceable, so the resolved catalog URL is checked with
  `validate_fetch_url` (rejects private/loopback/link-local/reserved hosts) and
  fetched with redirects refused; the SVCB record count and per-URL validation
  time are bounded; and publish refuses to silently overwrite an existing
  `_index._agents` pointer that targets a different host. The ARD card fetch
  reuses the same posture (SSRF-validated, size-capped, redirects refused).

## [0.25.0] - 2026-06-10

### Added

- **Full RFC 9460 ServiceMode SVCB support for the Infoblox UDDI backend.** The
  backend now declares `supports_private_svcb_keys = True`, so the DNS-AID
  custom SvcParams (`cap` / `cap-sha256` / `bap` / `policy` / `realm` / `sig` /
  `connect-*` / `enroll-uri`, encoded as the private-use keys
  `key65400`–`key65405`) are written natively on the SVCB record itself via the
  UDDI DNS Data API's `svc_params` list rather than demoted to a TXT companion.
  Verified against the live UDDI DNS Data API across the library, CLI, and MCP
  interfaces, including idempotent upsert, concurrent publish, adversarial
  values, and the SvcParam quote-breakout injection guard.

### Changed

- **The Infoblox UDDI backend emits true ServiceMode SVCB rdata.** SVCB records
  now carry their real `priority` (ServiceMode when `> 0`) and a structured
  `svc_params` list of `{"key", "value"}` objects. Previously the backend
  hardcoded `priority` to `0` (AliasMode) and dropped all SvcParams, mirroring
  a now-removed assumption that UDDI could not store them. Record listing and
  lookup render through a single shared presentation helper so `list_records`
  and `get_record` stay consistent. Records published by earlier versions
  continue to resolve; re-publishing upgrades them to ServiceMode in place.

### Fixed

- **Infoblox UDDI writes are now a safe in-place upsert (no data-loss window).**
  `create_svcb_record` / `create_txt_record` previously deleted the existing
  record before creating the replacement, so a rejected or transient failure on
  the follow-up create (throttle, 5xx, oversize payload during a re-publish)
  could leave the name with no record — for SVCB, an agent silently dropping out
  of DNS. The backend now reads the existing record and updates it in place with
  `PATCH` (creating with `POST` only when none exists), so a failed write leaves
  the previous record intact. This also resolves the repeated-index-update `409`
  the delete-then-create was working around, and heals duplicate records left by
  older non-idempotent writes. The expanded ServiceMode SvcParam payload made the
  previous window materially larger, so it is closed here alongside that change.

## [0.24.4] - 2026-06-10

### Fixed

- **`dns-aid[cli]` imports without the `mcp` extra.** The MCP telemetry seam
  imported `mcp.shared._httpx_utils.McpHttpClientFactory` at module load for a
  single return-type annotation, so `import dns_aid` (and therefore the CLI)
  failed with `ModuleNotFoundError: No module named 'mcp'` whenever the `mcp`
  extra was not installed. The import now lives under `TYPE_CHECKING`
  (`from __future__ import annotations` already keeps the annotation lazy), so
  the package and CLI import with the core dependencies alone.
- **`list` and `list_published_agents` surface flat-FQDN agents.** Listing
  filtered records by the `_agents` substring, which under draft-02 matched
  only the organization index and walkable aliases and silently missed every
  flat agent owner (`{name}.{domain}`). A new `dns_aid.core.lister` identifies
  DNS-AID records by structure (SVCB owners + companion TXT + `_agents`
  bookkeeping); the CLI `list` command and the `list_published_agents` MCP tool
  now report the same, complete set.
- **Idempotent Infoblox BloxOne writes.** `create_svcb_record` and
  `create_txt_record` POST-created records unconditionally, so repeated index
  updates and re-publishes accumulated duplicate records and eventually failed
  with `409 Conflict` on the `_index._agents` TXT. They now replace any
  existing record at the same `(name, type)` before writing — an upsert that
  matches the Route 53 backend's `UPSERT` contract and self-heals pre-existing
  duplicates.

## [0.24.3] - 2026-06-04

### Fixed

- **Flattened a stale nested SVCB zone example** in
  `docs/rfc/security-considerations.md` (Tampering → Zone Configuration)
  that the flat-FQDN migration missed. It now shows the draft-02 flat
  owner (`network.example.com` under `$ORIGIN example.com.`) instead of
  the legacy `_network._mcp` / `$ORIGIN _agents.example.com.` shape; the
  protocol stays in `alpn`/`bap`. The `wire-format-01.abnf` reference and
  legacy back-compat test fixtures intentionally keep the nested shape.

## [0.24.2] - 2026-06-04

### Changed

- **Repository URLs point to the `dns-aid` GitHub organization.** All
  `github.com/...` links and the `io.github.*` MCP server name now use
  `dns-aid/dns-aid-core` (was `infobloxopen/dns-aid-core`) across the
  README, `pyproject.toml` project URLs, `CITATION.cff`, docs, and
  packaging metadata, so the PyPI project-page links resolve to the
  current organization. (Reimplements the intent of #152 on top of
  current `main`.)

### Fixed

- **Restored the README IETF/LF positioning sections** ("Relationship to
  IETF", "Scope of this Repository", "Background and Comparison", and the
  Linux Foundation hosting note) that the 0.24.0 consolidation
  inadvertently dropped.
- **Repaired the CHANGELOG compare-link footer**, which had been frozen at
  `v0.13.4` — backfilled every release since and pointed `[Unreleased]` at
  the current version.

### Added

- **CI guard for the MCP Registry `mcp-name` tag.** A `readme-mcp-name` job
  fails any PR whose README lacks `mcp-name: io.github.dns-aid/dns-aid`, so
  the tag the MCP Registry validates against the published PyPI README
  cannot be silently dropped again (it regressed in 0.24.0 and broke the
  registry publish; restored in 0.24.1).

## [0.24.1] - 2026-06-04

### Fixed

- **Restore the `mcp-name` README tag** dropped during the 0.24.0
  consolidation, so the MCP Registry ownership validation against the
  published PyPI package succeeds. No functional change from 0.24.0 —
  the flat-FQDN migration and hardening shipped in 0.24.0.

## [0.24.0] - 2026-06-04

### Fixed — flat-FQDN completion

- **MCP `verify_agent_dns` accepts flat FQDNs.** `validate_fqdn` no
  longer requires the legacy `_agents` label, so verifying an agent at
  its flat owner `{name}.{domain}` (the draft-02 default) now works
  consistently across the SDK, CLI, and MCP surfaces.
- **JWS signature binding is DNS-normalized.** The verifier compares the
  signed `fqdn`/`target` to the record case-insensitively and ignoring a
  trailing dot, so a legitimately-signed record with a dotted or
  mixed-case endpoint is no longer falsely rejected.
- **CLI/MCP output the flat owner name.** `delete` / `search` output and
  the MCP unpublish result now show `{name}.{domain}` instead of the
  legacy nested name.
- **`index sync` enumerates flat primary owners.** Sync previously
  discovered agents only via the walkable AliasMode (`{name}._agents`)
  or the legacy shape, so a flat-only agent — the draft-02 default
  publish shape — was silently omitted from the `_index._agents` TXT
  enumeration (sync reported "No agents found to index"). It now detects
  flat owners by their companion TXT record (publish writes SVCB + TXT
  at the flat owner), reads the protocol off the SVCB SvcParams, and
  dedups against any walkable alias for the same agent.
- **Discovery reconciles the agent protocol from the SVCB record.** Under
  draft-02 the protocol lives in the record (`bap`, or `alpn` as the
  canonical carrier), not the FQDN. The discoverer now stamps the
  record's true protocol on every path — `discover_at_fqdn`, the
  common-name zone-walk, and the HTTP index — so a default-published
  `a2a` / `https` agent (which carries `alpn` and no `bap`) is no longer
  mislabeled `mcp`. The mislabel previously failed the JWS binding check
  (`payload.alpn == agent.protocol.value`) for a correctly-signed agent
  and selected the wrong protocol handler at invoke. The common-name
  fallback now also dedups by `(fqdn, protocol)`, so a flat owner probed
  once per candidate protocol yields a single record instead of duplicates.
- **Flat-FQDN parser accepts short/internal zones and normalizes.**
  `parse_dnsaid_fqdn` now accepts a flat owner in a two-label zone
  (`agent.internal`) and normalizes case + a trailing dot up front, so
  every consumer (discoverer, telemetry) sees lowercase, dot-trimmed
  labels rather than re-implementing it.

### Security — hardening

- **SVCB SvcParam injection closed on every free-form field.** The `bap`
  field validator already blocked SvcParam quote break-out injection; the
  same guard now applies to `cap` / `cap-sha256` / `policy` / `realm` /
  `sig` / `connect-meta` / `enroll-uri` on both `SvcbRecord` and
  `AgentRecord`. A value containing a double quote, backslash, or control
  character (which the Route53 / Cloudflare / DDNS presentation-format
  backends emit verbatim as `key="<value>"`) is rejected at the type
  boundary, so it cannot inject an attacker-controlled sibling
  SvcParamKey into the authoritative record.
- **JWKS fetch is SSRF-guarded, size-capped, and redirect-free.**
  `fetch_jwks` routes through `validate_fetch_url` + the streaming
  `safe_fetch_bytes` (64 KB cap, no cross-host redirects) instead of a raw
  `httpx.get` + unbounded `.json()`, and the per-process JWKS cache is
  bounded (FIFO eviction) so bulk cross-domain discovery can't grow it
  without limit. This is the input that stamps `signature_verified`.
- **JWS verification rejects algorithm and curve confusion.**
  `verify_signature` now requires the protected-header `alg` to be `ES256`
  (rejecting `none` / RSA / other), and `import_public_key_from_jwk`
  requires `kty="EC"`, `crv="P-256"`, a signing `use`, and 32-byte
  coordinates before any key material is trusted — closing
  algorithm/curve confusion now that the JWKS source is attacker-influenceable.
- **HTTP index fetch is bounded.** The agents-index fetch streams the body
  with a 1 MB cap and processes at most 500 agents from a single index, so
  a hostile index can't force an OOM or amplify into an unbounded
  per-agent SVCB + descriptor + JWKS fan-out.

### BREAKING

- **SVCB TargetName underscore validator is strict by default.**
  `dns_aid.publish()` and direct `SvcbRecord` / `AgentRecord`
  construction now reject endpoints containing any underscored DNS
  label, because the CA/Browser Forum Baseline Requirements and
  RFC 5280 dNSName SANs forbid underscored labels — a publicly-issued
  x.509 certificate cannot cover such a name. This is a deliberate,
  versioned tightening per draft-mozleywilliams-dnsop-dnsaid-02
  §3.2 (Known Organization, Unknown Agent).

  **Migration from 0.23.0** for deployments that intentionally
  publish underscored internal endpoints (not behind public PKI):

  1. Preferred: rename the endpoint to use only LDH labels (letters,
     digits, hyphens). This is the long-term spec-conformant path.
  2. Operator opt-in: set `DNS_AID_ALLOW_UNDERSCORE_TARGET=1` on the
     publishing process AND pass `allow_underscore_target=True` to
     `publish()`. Both are required — the env gate prevents a calling
     LLM or MCP client from unilaterally downgrading the MUST.
  3. The opt-in surfaces `dns_aid.underscore_bypass` on
     `PublishResult.warnings` (caller-visible structured signal) and
     in structlog with `warning_class="dns_aid.underscore_bypass"`,
     so operators can count and alert per zone.

  Downstream wrappers and controllers that call `publish()` will
  need to thread the new flag through their own config surface (CRD
  field, CLI flag, env var) to preserve any intentional
  underscored-endpoint behaviour. Until that wiring lands, those
  deployments must rename the endpoint to LDH labels.

### Changed

- **Repository moved to the vendor-neutral `dns-aid` GitHub organization** (`github.com/dns-aid/dns-aid-core`), ahead of Linux Foundation graduation. Previous `infobloxopen/dns-aid-core` URLs redirect automatically, so existing clones, links, and badges continue to work. Contributors should update their git remotes (`git remote set-url <remote> https://github.com/dns-aid/dns-aid-core.git`). The PyPI Trusted Publisher and MCP Registry namespace are being updated to match the new organization.

### Added — `well-known` SvcParamKey and TargetName validator (draft-02)

- **New `well-known` SvcParamKey** at the project's interim private-use
  code point `key65409` (final IANA assignment deferred per draft §7.1).
  Carries an RFC 8615 path the discoverer reconstructs as
  `https://<svcb-target>/.well-known/<value>` and fetches as the
  capability descriptor. Independent of `cap`; both may be present.
- **Absolute-path well-known values** (per draft Figure 3) — values
  starting with `/` (e.g. `/.well-known/agent-card.json`,
  `/not-well-known/other-card.json`) are used as origin-relative paths
  without double-prefixing. Bare suffixes still get the `/.well-known/`
  prefix.
- **`validate_well_known_path`** constrains the value to a safe
  character class (`[A-Za-z0-9._-]` per segment, length-bounded, no
  `..` traversal, no `?` / `#` / control chars). Enforced on both
  publish and discover; field-validator on `SvcbRecord.well_known_path`
  and `AgentRecord.well_known_path` so direct model construction can't
  bypass.
- **`cap_sha256_verified: bool`** field on `AgentRecord` / `SvcbRecord`.
  True only when the discoverer actually fetched the descriptor AND
  the SHA-256 of its bytes matched `cap_sha256`. Consumers keying
  trust off the integrity pin MUST check this flag — the mere presence
  of `cap_sha256` is no longer a sufficient signal. Dangling case
  (pin declared, never applied) logs a structured WARN with
  `warning_class="dns_aid.dangling_cap_sha256"`.
- **`PublishResult.warnings: list[str]`** — non-fatal advisories
  raised during the publish path, surfaced as stable warning-class
  identifiers (e.g. `dns_aid.underscore_bypass`) so consumers can
  match exactly without log-string parsing.
- **`capability_source="descriptor_unreachable"`** — distinct
  provenance value when a record declares a `cap` or `well-known`
  locator but the descriptor fetch fails (timeout, TLS error, 5xx).
  Lets consumers tell transient outages from mis-configurations
  without scraping log lines.
- **`CapabilitySource` `Literal` consolidated in `core.models`** —
  single source of truth for provenance values; the discoverer,
  SDK, indexer, and `AgentRecord` all import the same symbol.
- **Per-agent descriptor-fetch budget** — descriptor fetches are
  now bounded by `asyncio.wait_for` with a 12-second total budget.
  A single slow endpoint can no longer stall a bulk-discovery loop;
  the agent records `capability_source="descriptor_unreachable"`.
- **`validate_no_underscore_in_target`** — TargetName underscore
  validator with operator-only bypass. The bypass requires both the
  per-call `allow_underscore=True` flag AND
  `DNS_AID_ALLOW_UNDERSCORE_TARGET=1` in the environment. Field
  validators on `SvcbRecord.target` and `AgentRecord.target_host`
  honour the same env gate so the rule fires at the type boundary.

### Changed — correctness

- **Non-HTTPS `cap` (URN, JSON-Ref) falls back to `well-known`** at
  fetch time. Earlier `cap` presence was terminal, silently disabling
  a perfectly good `well-known` and downgrading discovery to
  unauthenticated TXT.
- **`cap > well-known` precedence** now proven at fetch time, not
  just at serialization. When both are set and `cap` is https-fetchable,
  the cap URL drives the fetch and `capability_source="cap_uri"`.
- **DNSSEC docstring on `validator.py`** rewritten to quote the
  draft's actual SHOULD posture (§6.2) instead of the earlier
  MAY/MUST framing. Also no longer overstates what the code does on
  this branch — the fail-closed DANE demotion ships separately on
  #155.

### Security

- **pyjwt 2.12.1 → 2.13.0** clears PYSEC-2026-175 / 177 / 178 / 179.

### Internal

- Validation logger migrated from stdlib `logging` to project-standard
  `structlog`.
- `_parse_svcb_custom_params` derives its recognised key set from
  `DNS_AID_KEY_MAP` (was a hand-maintained literal that needed three-
  file edits per new key).
- `to_params()` reads `DNS_AID_SVCB_STRING_KEYS` once per call (was up
  to 11× per serialization).

### BREAKING CHANGE — `bap` SvcParamKey is now a single scalar

The `bap` SvcParamKey value type changed from `list[str] | None` to
`str | None` across the public API: `publish()`, the CLI `--bap`
flag, the MCP `publish_agent_to_dns` tool, and the `AgentRecord` /
`SvcbRecord` Pydantic models.

The value form follows draft-02 §5.1: bare (`mcp`, `a2a`) or
versioned with the draft's `=` delimiter (`mcp=1.0`, `a2a=1.1`).

- `AgentRecord(bap=["mcp"])` now raises `ValidationError`. Field
  validators on both models reject the list form at the type
  boundary so the break direction is pinned.
- `--bap mcp,a2a` no longer auto-splits — the CLI passes the value
  through verbatim and the validator rejects the comma. Operators
  who want both protocols publish two SVCB records, one per
  protocol.
- The MCP tool's input schema for `bap` changed from `array` to
  `string`. Clients that bind to the JSON schema need updates.
- The previous concatenated form (`mcp2.1`, `a2a1.0`) is rejected
  because it is ambiguous to parse back into protocol and version.

This is experimental territory in the draft (§FutureWork), but the
public-API shape change still warrants the version bump. A new
shared `dns_aid.core.bap.normalize_bap` helper coerces legacy
comma-strings and list inputs into the canonical scalar on the
discover / SDK / indexer paths so existing wire data on the network
keeps deserializing without operator intervention.

### Security

- **`bap` field validator closes a SvcParamKey injection
  vulnerability.** A crafted value such as `mcp" key65500="x` used
  to round-trip verbatim through `to_params()` and the backend
  formatters; dnspython would then parse two SvcParamKeys, with the
  second attacker-controlled. On a multi-tenant publish path that is
  server-side parameter injection. The new validator rejects
  quotes, spaces, commas, and any character that could break SVCB
  SvcParam quoting at every construction path.

### BREAKING CHANGE — draft-02 flat FQDN + walkable AliasMode

This release flips the wire-format default from
draft-mozleywilliams-dnsop-dnsaid-01 to -02. The primary agent owner is
now the flat FQDN `{name}.{domain}` (valid as an x.509 SAN dNSName); the
agent protocol no longer travels in the FQDN — it lives in the SVCB
`bap` SvcParamKey (or `alpn` when only one protocol is supported).

Anyone with -01 records in production will need to either republish or
opt into a per-call legacy fallback. See **Migrating from -01** below.

### Added

- **Flat primary owner record** at `{name}.{domain}`. SVCB + companion
  TXT are written at this name on every publish.
- **Optional walkable AliasMode** at `{name}._agents.{domain}` pointing
  at the flat primary owner. **Off by default** under -02 to avoid an
  enumeration handle — see `docs/privacy-considerations.md`. Opt in
  per-publish via `publish_walkable_alias=True`, the CLI `--walkable`
  flag, or the MCP `publish_walkable_alias=true` kwarg.
- **Per-call legacy fallback** kwarg `allow_legacy: bool | None` on
  `discover()` / `discover_at_fqdn()`. When set, a flat-FQDN miss falls
  back to the -01 shape; the resulting `AgentRecord` is stamped
  `legacy_resolved=True` so downstream filters can down-weight it.
  The env-flag form `DNS_AID_LEGACY_01_FALLBACK=1` is preserved as a
  process-wide back-compat for callers that can't easily thread the
  kwarg; it now also logs a warning on each use and stamps the result.
- **Per-agent DNSSEC validation** under flat-FQDN. Each agent's owner
  is checked independently; the result-level `dnssec_validated` is
  True only when every agent's check passed.
- **`legacy_resolved: bool`** field on `AgentRecord` for filter-side
  visibility into legacy-shape records.
- **`docs/privacy-considerations.md`** — explains the enumeration vs.
  discovery trade-off and when to enable the walkable record.
- **`SVCB_ALIAS_MODE` / `SVCB_SERVICE_MODE`** constants in
  `dns_aid.core.models` so backend code reads `priority=SVCB_ALIAS_MODE`
  instead of a bare integer.
- **`dns_aid.core.fqdn.parse_dnsaid_fqdn`** — a single FQDN parser
  recognising all three shapes; the discoverer's `_parse_fqdn` and the
  telemetry's `_parse_signal_fqdn` are thin projections over it.

### Changed — Security

- **JWS signature now binds to the record.** `signature_verified` is
  True only when the signed `RecordPayload` fields (`fqdn`, `target`,
  `port`, `alpn`) match the AgentRecord — closing a hole where a
  validly-signed `sig` could be lifted off one record and pasted onto
  a spoofed SVCB pointing at an attacker host.
- **`cap-sha256` mismatch now refuses the record** instead of silently
  downgrading to TXT fallback. `fetch_cap_document` raises
  `CapDigestMismatchError` on digest mismatch (distinct from network
  failure); the discoverer catches it and drops the affected record.
  TXT-fallback records no longer carry `cap_sha256` because the pin
  doesn't apply to the data we ended up using.
- **`well-known` SvcParamKey value is now validated** to a safe
  RFC 8615 single-segment suffix (`^[A-Za-z0-9._-]+$`, length-bounded,
  no `..` traversal) on both publish and discover. Prevents path
  traversal, query-string injection, and fragment injection through
  the SVCB → URL reconstruction.
- **Walkable AliasMode target is the flat primary owner.** Was the
  endpoint host, which only coincided with the flat owner when those
  names happened to match.
- **DANE score gates on DNSSEC.** A TLSA record without a DNSSEC chain
  has no integrity guarantee (RFC 6698 §10.1); the validator now
  demotes `dane_valid` to `None` in that case, and `security_score`'s
  +15 for DANE is gated on `dnssec_valid` as a second-line guard.
- **`unpublish()` reports success only when the primary record was
  deleted (or was already absent and cleanup ran).** Earlier the
  success boolean OR'd in walkable / legacy cleanup, so a primary
  delete that silently failed on Route53 / Cloudflare could be masked
  by an unrelated cleanup succeeding — the MCP server would then
  de-index a still-live agent.
- **Agent name is validated at publish.** `validate_agent_name()` is
  now called on the publisher path (previously only on the MCP path),
  so SDK / CLI callers can't land records whose flat-FQDN SAN would
  be unrepresentable.
- **Underscore-target bypass log is now structured `WARN`** with a
  `warning_class="dns_aid.underscore_bypass"` key so log aggregators
  can count and alert on deliberate opt-ins per zone.

### Changed — Code quality

- `sync_index` performs a single backend enumeration instead of two
  (the second was a subset of the first; doubled API quota burn on
  every sync).
- `discover_at_fqdn` for flat / walkable shapes resolves DNS once and
  reads the actual protocol from the record's `bap` (preferred) or
  `alpn` field instead of firing MCP-then-A2A back-to-back.
- Validation logger migrated from stdlib `logging` to project-standard
  `structlog`.

### Migrating from -01

1. **Re-publish your agents.** The publisher writes the flat shape by
   default; nothing else to do for new records.
2. **Existing -01 records keep resolving** when consumers set
   `allow_legacy=True` on `discover()` or set the env-flag form
   `DNS_AID_LEGACY_01_FALLBACK=1`. The returned `AgentRecord` will
   have `legacy_resolved=True` so filters can down-weight.
3. **`unpublish()` cleans up both shapes** in one call. No flag needed.
4. **Walkable record is now opt-in.** Operators relying on
   DNS-SD-style enumeration need to pass `--walkable` (CLI) /
   `publish_walkable_alias=True` (SDK/MCP) — see
   `docs/privacy-considerations.md`.

## [0.23.0] - 2026-05-26

### Added — Production-grade OpenTelemetry integration (spec 005)

Closes a 3.5-month-old docs/code drift. The `TelemetryManager` exporter
class has lived in the SDK since v0.5.0 (Feb 2026) but was never connected
to `AgentClient.invoke()` — setting `otel_enabled=True` produced no spans.
This release wires everything end-to-end with production-grade hardening.

**New on the wire**:

- **Spans on every invoke**: `dns-aid.invoke {agent_fqdn}` (SpanKind=CLIENT)
  with attributes for agent identity, method, status, latency, cost, DNSSEC.
- **W3C Trace Context propagation**: outbound MCP/A2A/HTTPS requests carry
  `traceparent` (and `tracestate`/`baggage` when applicable) when an OTEL
  span is active. Downstream OTEL-instrumented agents see linked traces.
- **Metrics**: histogram + 3 counters on every invoke regardless of span
  sampling — `dns_aid.invocation.{duration,count,error_count,cost}` with
  default labels `{protocol, status}`.

**New SDK surface**:

- `SDKConfig.otel_sampler` — sampler name (always_on, always_off,
  traceidratio, parentbased_*). `None` defers to OTEL SDK default.
- `SDKConfig.otel_environment` — populates `deployment.environment`
  resource attribute.
- `SDKConfig.otel_metric_labels` — opt-in high-cardinality labels
  (`fqdn`, `caller`, `tool`).
- New env vars: `DNS_AID_SDK_OTEL_SAMPLER`, `DNS_AID_SDK_OTEL_ENVIRONMENT`,
  `DNS_AID_SDK_OTEL_METRIC_LABELS`.
- Standard OTEL env vars honored: `OTEL_TRACES_SAMPLER`,
  `OTEL_TRACES_SAMPLER_ARG`, `OTEL_PROPAGATORS`, `OTEL_RESOURCE_ATTRIBUTES`,
  `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_ENDPOINT`,
  `OTEL_EXPORTER_OTLP_CERTIFICATE`.

**New optional dep**: `opentelemetry-exporter-otlp-proto-grpc>=1.20.0,<2.0.0`
in the `otel` extra — required for `otel_export_format="otlp"`. Without
this package the SDK silently fell back to console (a footgun fixed here).

**Structured logging trace correlation**: every structlog event emitted
while an OTEL span is active automatically carries `trace_id` and `span_id`
matching the span. Always-on processor in `dns_aid.utils.logging` — works
even when the integrator's own application provides OTEL (the SDK does not
need to be the one to start the span). Cost when no span is active: ~100 ns.

### Hardening — production release-blockers

- **Credential sanitization in span attributes** (FR-019, FR-020):
  `dns_aid.agent.endpoint` and span status descriptions are sanitized
  through `dns_aid.utils.url_safety.redact_url_for_log()` to strip
  `user:pass@` userinfo from URLs before they land on spans. Without
  this, callers using `AgentRecord` with credentialed endpoint URLs
  would have leaked credentials to every span exported to a (typically
  multi-tenant) observability backend.
- **asyncio.CancelledError propagates unchanged** (FR-022): all OTEL
  defensive try/except blocks use `except Exception:` (not `except
  BaseException:`); the span context manager's `__exit__` returns None
  so the protocol does not suppress exceptions. Cancellation semantics
  preserved exactly.
- **Flush on AgentClient close** (FR-023, FR-024): `AgentClient.__aexit__`
  calls `TelemetryManager.force_flush(5000ms)` before closing httpx,
  so short-lived processes (CI jobs, Lambda invocations, scripts) do
  not lose their last batch of spans.
- **Rate-limited WARN logs** (FR-025): every OTEL warning event
  (`sdk.otel_error`, `sdk.otel_propagation_failed`, `sdk.otel_init_failed`,
  `sdk.otel_unavailable`, `sdk.otel_singleton_conflict`,
  `sdk.otel_flush_failed`) is rate-limited to at most one per
  (event_name, instance_id) per 60-second window, with a summary log
  emitted when the window expires. A chronically-down collector cannot
  fill the log stream.
- **Provider-join detection** (FR-008): SDK does NOT call
  `trace.set_tracer_provider()` or `metrics.set_meter_provider()` when
  the integrator has already wired their own provider. Joins via
  `trace.get_tracer("dns-aid-sdk")` against the existing provider
  instead. Same for meter.
- **Service version fix** (FR-009): the `service.version` resource
  attribute now reads from `dns_aid.__version__` dynamically. Replaces
  the bug where `"0.4.9"` was hardcoded since v0.5.0.
- **OTEL SDK upper version bound** (FR-027): pinned
  `opentelemetry-api>=1.20.0,<2.0.0` and `opentelemetry-sdk>=1.20.0,<2.0.0`.
  Major version bumps now require a deliberate compat audit.
- **`BatchSpanProcessor`** replaces `SimpleSpanProcessor` for async
  export — production exporters no longer block the invoke path.

### Backward compatibility

- `otel_enabled=False` (the default) produces byte-identical SDK behavior
  to v0.21.3 — no new HTTP headers on outbound requests, no new structlog
  event keys, no new threads, no `opentelemetry` import.
- Existing 17 OTEL test cases in `tests/unit/sdk/test_otel.py` continue
  to pass unchanged (backward-compat shim for the `_build_span_attributes`
  method).
- `dns_aid.sdk.client` imports successfully with `opentelemetry`
  uninstalled when `otel_enabled=False`.

### Tests

- 47 new tests across:
  - `tests/unit/sdk/test_otel_wiring.py` — span emission, sanitization,
    cancellation, flush, rate-limiting (16 tests including 4
    release-blocker hardening verifications)
  - `tests/unit/sdk/test_otel_propagation.py` — W3C trace context
    injection in HTTPS, A2A, and the propagation function in isolation
    (6 tests)
  - `tests/unit/sdk/test_otel_span_lifecycle.py` — span active during
    handler, duration matches latency, lifecycle on exception (3 tests)
  - `tests/unit/sdk/test_otel_provider_safety.py` — sampler validation,
    sampler resolution precedence, provider-join (12 tests)
  - `tests/unit/sdk/test_otel_backward_compat.py` — no OTEL headers when
    disabled, invocation result shape unchanged (3 tests)
  - `tests/unit/sdk/test_otel_no_opentelemetry.py` — SDK works with
    opentelemetry uninstalled, WARN emitted when enabled-but-unavailable
    (3 tests)
  - `tests/unit/utils/test_logging_trace_correlation.py` — structlog
    correlation processor (4 tests)
- Autouse fixture in `tests/unit/sdk/conftest.py` and
  `tests/unit/utils/conftest.py` resets OTEL singleton + global state
  before and after every test — prevents flakiness from singleton state
  leaking across tests in random order.

### Documentation

- New `docs/integrations/opentelemetry.md` — end-to-end guide including
  authenticating to managed collectors (Honeycomb, Grafana Cloud,
  Datadog), sampler configuration, propagation contract, high-cardinality
  label opt-in, and failure modes.
- `docs/architecture.md` updated to describe the actual shipped wiring.
- New example: `examples/integration_otel_collector/` with
  docker-compose Jaeger, OTEL-instrumented FastAPI downstream agent, and
  a caller — runnable end-to-end in under 10 minutes.

### Specs

Full spec materials in `specs/005-otel-production/` — spec.md, plan.md,
design-decisions.md, hardening-addendum.md, research.md, data-model.md,
quickstart.md, contracts/, tasks.md.

## [0.21.3] - 2026-05-26

### Fixed

- **`check_target_policy()` dropped caller-supplied `tool_name`**:
  `dns_aid.sdk.policy.guard.check_target_policy()` constructed a
  `PolicyContext` but did not expose `tool_name` as a kwarg, so callers
  who wanted tool-name-based policy enforcement (e.g., MCP servers gating
  on `tools/call`) had to bypass the helper and build `PolicyContext`
  directly. The data model already supported the field —
  `PolicyContext.tool_name` has been present since the policy engine
  shipped — the helper just didn't plumb it through.

  **Fix**: add an optional `tool_name: str | None = None` kwarg to
  `check_target_policy()` and forward it into the `PolicyContext`.
  Strictly additive; existing call sites continue to work unchanged.
  The denial log entry now also records `tool_name` for observability.

  **Use case**: MCP servers integrating with `dns-aid` can now write:

  ```python
  from dns_aid.sdk.policy.guard import check_target_policy

  result = await check_target_policy(
      policy_uri=agent.policy_uri,
      method="tools/call",
      tool_name=tool_name,
  )
  if result.denied:
      return {"error": "policy_denied", ...}
  ```

  No more shim wrappers in caller projects.

### Tests

- `tests/unit/mcp/test_policy_guard.py::TestCheckTargetPolicy::test_tool_name_forwarded_to_context`
  captures the `PolicyContext` constructed inside the helper and asserts
  the kwarg lands on `ctx.tool_name`.
- `test_tool_name_defaults_to_none` pins the backward-compatibility
  contract: callers that omit the new kwarg see `ctx.tool_name is None`,
  matching pre-v0.21.3 behaviour.

## [0.21.2] - 2026-05-22

### Fixed

- **Route 53 backend ignored `ROUTE53_ZONE_ID` env var**: `Route53Backend.__init__`
  read `AWS_REGION` from the environment but silently dropped `ROUTE53_ZONE_ID`,
  even though `dns_aid/cli/backends.py` advertised the variable as "auto-detected
  if omitted." The CLI (`dns-aid publish`) and the MCP server both construct the
  backend via `create_backend("route53")`, which calls `Route53Backend()` with no
  keyword arguments — so callers who set only the env var always fell through to
  a `ListHostedZones` paginated API call, requiring the broader
  `route53:ListHostedZones` IAM permission and adding an avoidable round-trip to
  every publish.

  Route 53 was the only backend with this gap — every other backend
  (`Cloudflare`, `NS1`, `Cloud DNS`, `BloxOne`, `NIOS`, `DDNS`) already used the
  `kwarg or os.environ.get(VAR)` pattern. The fix brings Route 53 into line.

  **Fix**: `self._zone_id = zone_id or os.environ.get("ROUTE53_ZONE_ID")` in
  `src/dns_aid/backends/route53.py`. Explicit `zone_id=` kwarg continues to take
  precedence; env var is consulted only when the kwarg is unset. No API change,
  no behavior change for callers who already passed `zone_id` explicitly.

  **Operational benefit**: callers who set `ROUTE53_ZONE_ID` can now scope their
  IAM policy to `route53:ChangeResourceRecordSets` on the specific zone and skip
  the `route53:ListHostedZones` grant. The fallback path (no kwarg, no env var)
  still works unchanged — `_get_zone_id()` discovers the zone via API when
  `self._zone_id` is unset.

### Tests

- New `tests/unit/test_route53_backend.py` cases pin the contract:
  `test_init_no_zone_id_no_env`, `test_init_zone_id_from_env`,
  `test_init_kwarg_wins_over_env` (precedence), plus a new test class
  `TestRoute53GetZoneIdEnvShortCircuit::test_get_zone_id_short_circuits_on_env_var`
  that asserts no boto3 client is constructed when the env var alone supplies
  the zone ID.
- `TestRoute53FactoryWiring::test_factory_with_env_var` /
  `test_factory_without_env_var` cover the `create_backend("route53")` factory
  path the CLI and MCP server both use.
- `TestRoute53AdvertisedEnvContract::test_route53_zone_id_in_optional_env_registry`
  pins the docs/code contract — if a future change drops `ROUTE53_ZONE_ID` from
  `BACKEND_REGISTRY` or stops honoring it, the test fails.
- Live integration verified against AWS Route 53: CLI (`dns-aid publish`), MCP
  server (`publish_agent_to_dns` tool), and direct SDK use all honor the env
  var; control case without the env var still falls through to API discovery.

## [0.21.1] - 2026-05-20

### Fixed

- **DDNS backend `list_records()` yield shape ([#137](https://github.com/dns-aid/dns-aid-core/issues/137))**:
  `DDNSBackend.list_records()` previously yielded one dict per rdata with a
  singular `data: str(rdata)` key, diverging from every other backend
  (Route53, Cloudflare, NS1, Cloud DNS, BloxOne, NIOS, Mock) which yield
  one dict per RRset with a `values: list[str]` key per the documented
  contract. `core.indexer.read_index()` reads `values` per the contract,
  so the divergent shape made existing index entries invisible to
  DDNS-backed zones — each `publish_agent()` call overwrote the index TXT
  record with only its own entry instead of merging.

  Discovered and diagnosed by external contributor
  [@yiyuandao](https://github.com/yiyuandao). The DDNS multi-agent +
  `read_index()` scenario was never exercised by the existing BIND9
  integration test, which only published single agents.

  Fix: DDNS now groups all rdata at a `(name, type)` tuple into a single
  yielded dict with `values: list[str]`, matching the contract.

### Tests

- Two new unit tests in
  `tests/unit/test_ddns_backend.py::TestDDNSBackendListRecords`:
  `test_list_records_yields_values_list_not_data_string` (pins the
  yield-shape contract) and `test_list_records_groups_multiple_rdata_into_one_dict`
  (pins the grouping behavior — N rdata at one (name, type) → 1 yielded
  dict, not N).
- New live integration test
  `tests/integration/test_ddns.py::TestDDNSBackend::test_multi_agent_index_merging`
  publishes two agents through DDNS and asserts the merged index TXT
  record contains both. Closes the test-matrix hole that allowed #137 to
  ship in the first commit (2026-01-16) and survive every release since.

## [0.21.0] - 2026-05-19

> Lazy credential resolution via `credential_provider` callback — enables RFC 8693
> token exchange, AWS STS assume-role, and other per-invoke credential minting
> patterns through a single opt-in callback. Extends `SigV4AuthHandler` with
> explicit AWS credentials so the same SDK contract works uniformly across all
> six authentication handlers. Strictly additive — every existing call site
> continues to function unchanged.

### Added

- **`credential_provider` keyword parameter** on `AgentClient.invoke()` — an
  opt-in async callable that takes the target `AgentRecord` and returns a
  credentials dict, awaited lazily at invoke time. Suited for short-lived
  delegation tokens (RFC 8693 token exchange against Keycloak, Okta, Auth0,
  Ping Identity, and any other RFC 8693-compliant IdP), AWS STS assume-role
  per invocation, HashiCorp Vault dynamic secrets, and HSM/KMS-backed
  signing keys. Precedence:
  `auth_handler > credentials > credential_provider > no_auth`.
- **`CredentialProviderError` exception class** in `dns_aid.sdk.exceptions` —
  wraps provider-side failures with the original exception preserved via
  `__cause__` for debugging. The wrapper's serialised surface (`str`,
  `repr`, `args`) contains no credential values from the provider's return
  dict, guaranteed by sentinel-based regression tests.
- **`SigV4AuthHandler` explicit-credentials extension** — three new optional
  keyword arguments (`access_key`, `secret_key`, `session_token`) on the
  constructor enable per-invoke STS credentials supplied directly by the
  application instead of the boto3 default credential chain. The existing
  boto3 chain remains the fallback when explicit credentials are not
  supplied (backward-compatible default behavior preserved).
- **`SDKConfig.credential_provider_timeout`** — bounds the await on the
  `credential_provider` callback. Default 30 seconds; configurable via env
  var `DNS_AID_CREDENTIAL_PROVIDER_TIMEOUT`. Hanging providers surface as
  `CredentialProviderError` with the underlying `TimeoutError` preserved as
  `__cause__`.
- **`docs/security-credentials.md`** — first-class security posture
  document with a per-handler security matrix covering all six auth
  handlers. Reviewers can answer the eight standard credential-handling
  questions (logging, caching, exception sanitisation, concurrency, opt-in
  compatibility, audit trail, air-gapped operation, FIPS / FedRAMP
  alignment) in under one hour of code inspection.
- **`docs/architecture.md` — "Caller-side credential application" section**
  documenting the three resolution paths and the SDK's credential-handling
  boundary.

### Changed

- `AgentClient._resolve_auth()` is now async and accepts the new
  `credential_provider` parameter. Backward-compatible: existing callers
  going through `AgentClient.invoke()` are unaffected.
- `SigV4AuthHandler` constructor accepts three new optional keyword
  arguments (`access_key`, `secret_key`, `session_token`) — additive.
  Every pre-existing constructor call pattern continues to work without
  source change. Verified by `tests/unit/sdk/test_sigv4_backward_compat.py`.

### Security

- **botocore.auth DEBUG-level session-token leak suppressed** during SigV4
  signing. botocore's `SigV4Auth.add_auth()` logs the canonical request at
  DEBUG level, which includes the `x-amz-security-token` header value (the
  STS session token). Any application running with botocore at DEBUG level
  would otherwise leak session tokens. The SDK temporarily disables the
  `botocore.auth` logger for the duration of the signing call, using a
  reference-counted thread-safe suppression so concurrent SigV4 signings
  cannot corrupt the logger state. Verified by sentinel-based regression
  tests.
- **Provider exception sanitisation**: when the `credential_provider`
  callback raises, the SDK wraps the exception in `CredentialProviderError`
  with the original exception preserved as `__cause__`. The wrapper's
  serialised surface contains no credential values from the provider's
  return dict.
- **Provider return-shape validation**: a `credential_provider` that
  returns a non-dict value (raw string, list, etc.) surfaces a clear
  `CredentialProviderError` naming the wrong type — instead of a cryptic
  downstream failure in the auth registry.
- **Cancellation passthrough**: `asyncio.CancelledError` from the provider
  is propagated cleanly without being wrapped in
  `CredentialProviderError`, preserving cooperative cancellation patterns
  at the caller.
- **`SigV4AuthHandler` validation messages credential-clean**: partial
  credential supply (e.g., `access_key` without `secret_key`) raises
  `ValueError` with a static message; supplied credential values never
  appear in the error.
- **`SigV4AuthHandler` empty / whitespace credentials rejected at
  construction**: supplying `access_key=""`, `secret_key=""`, or
  `session_token=""` (or whitespace-only equivalents) raises `ValueError`
  with a credential-clean message instead of producing a confusing
  botocore canonical-request error at signing time. Field name is named
  in the error; supplied value never appears.
- **Generic provider-failure observability log**: when the
  `credential_provider` callback raises a non-timeout exception, the SDK
  now emits a `sdk.credential_provider_failed` debug log carrying the
  exception **type name only** (never the message or args, which a buggy
  provider could populate with credential material). Symmetric with the
  existing `sdk.credential_provider_timeout` log so operators get
  per-handler debug traces for any provider failure mode.
- **Documented disputed CVE-2025-45768** (`pyjwt 2.12.1`). This CVE is
  disputed by the pyjwt maintainer per the
  [NVD entry](https://nvd.nist.gov/vuln/detail/CVE-2025-45768) ("Analyzed"
  status, with the supplier's note that the key length is chosen by the
  application, not the library). The maintainer's own pyjwt Security
  Advisories list does not include CVE-2025-45768; Snyk's vulnerability
  database does not list it either. DNS-AID does not generate JWTs in
  the SDK path. Suppressed in `pip-audit` per the established repo
  pattern with a per-CVE rationale comment; publicly acknowledged in
  `SECURITY.md` "Accepted dependency vulnerabilities" section with the
  full dispute context. Re-evaluation tracked at
  [#141](https://github.com/dns-aid/dns-aid-core/issues/141).

### Tests

- 70 new unit tests across `tests/unit/sdk/` covering precedence,
  per-handler security regressions, error sanitisation, concurrency,
  hardening invariants, SigV4 explicit-credentials behavior selection
  table, and backward-compatibility locks.
- Live integration tests:
  - **Keycloak Docker**
    (`tests/integration/test_credential_provider_oauth_keycloak.py`):
    end-to-end RFC 8693 token exchange against a locally-spun-up
    Keycloak. Bundled `docker-compose.yml` makes the test reproducible
    without a paid SaaS tenant.
  - **Okta tenant**
    (`tests/integration/test_credential_provider_oauth_okta.py`): RFC 8693
    token exchange against a real Okta Custom Authorization Server.
    Documented tenant-licensing requirement (Workforce Identity Cloud
    Cross-App Access).
  - **AWS STS**
    (`tests/integration/test_credential_provider_aws_sts.py`): live
    validation against real AWS API Gateway with IAM auth. Three passing
    tests verify explicit-credentials signing, per-invoke freshness, and
    log-suppression non-interference with real signing.
  - **Per-target scoping**
    (`tests/integration/test_credential_provider_per_target_scoping.py`):
    live multi-tenant test that constructs two `AgentRecord`s with
    distinct `realm` values and asserts the provider is invoked exactly
    once per target with the corresponding agent context. Proves the
    multi-tenant invariant against real AWS.
- 3 new unit tests in
  `tests/unit/sdk/test_credential_provider_per_target.py` covering
  provider receives the correct `AgentRecord`, per-target derivation
  from agent attributes, and sequencing across multiple targets without
  state contamination.
- 6 new unit tests in `tests/unit/sdk/test_sigv4_explicit_credentials.py`
  covering empty / whitespace credential rejection (access_key,
  secret_key, session_token) plus a sentinel-based credential-clean
  invariant for the ValueError messages.
- 1 new unit test in `tests/unit/sdk/test_credential_provider_hardening.py`
  covering the `sdk.credential_provider_failed` debug log: asserts the
  exception type name is logged but the exception's args (which the test
  populates with a sentinel) never appear in any captured log event.

### Chore

- Lint sweep across `tests/` and `examples/` — resolved 52 pre-existing
  ruff findings (35 auto-fixed; 17 manual: 10 `E741` `l → line` renames
  in policy zone tests, 4 `F841` unused-locals, 2 `N805` deliberate
  `inner_self` nested-handler exceptions with `noqa`, 1 `B017` narrowed
  to `pydantic.ValidationError`). Mandatory CI gate (`ruff check src/`)
  was already clean.

### Documentation

- New: `docs/security-credentials.md` (centrepiece security posture
  document). Includes a Mermaid sequence diagram of the RFC 8693
  token-exchange flow, a decoded delegation-JWT payload showing the
  actor / subject claim chain (`sub` / `act` / `azp` / `aud`), and a
  "Known limitations" subsection naming proof-of-possession bindings
  (RFC 9449 DPoP, mTLS, FAPI PAR) that require a custom `auth_handler`
  override today.
- New: `examples/integration_oauth2_token_exchange.py` and its
  companion `.README.md` — canonical RFC 8693 token-exchange pattern
  with audit-trail explanation and per-IdP notes (Keycloak / Okta /
  Auth0 / Microsoft Entra ID).
- New: `examples/integration_aws_sts_assume_role.py` and its companion
  `.README.md` — canonical per-invoke STS assume-role pattern with SigV4
  signing, multi-tenant role derivation, and production-hardening
  guidance.
- New: `tests/integration/fixtures/keycloak-compose.yml`,
  `keycloak-realm.json`, and `README.md` documenting bring-up flow and
  per-IdP setup requirements.
- Updated: `docs/architecture.md` adds a "Caller-side credential
  application" section.
- New: `scripts/audit_credential_handling.py` — static analysis sweep
  for credential-shaped attribute names in `structlog` calls. Zero
  findings against the SDK source; suitable for use as a CI safety
  gate.

## [0.20.0] - 2026-05-09

### Security

- **DCV verifier hardened to fail-closed**: `verify()` now requires an explicit `expiry=` field; missing, malformed, or `"never"` expiry values return `verified=False` instead of silently passing. Bare-string tokens (no `token=` prefix) are no longer accepted. All five confirmed exploits from the security review are closed.
- **`bnd-req` enforcement**: `verify()` accepts a new `expected_bnd_req` parameter; when supplied, the record's `bnd-req` field must match exactly, preventing cross-vendor token reuse (DCV hazard H2). CLI and MCP tool updated accordingly.
- **`agent_name` injection prevented**: `issue()` now validates `agent_name` through `validate_agent_name()` before embedding it in the `bnd-req` field, blocking space-separated RDATA injection.
- **Constant-time token comparison**: Token matching in `verify()` uses `hmac.compare_digest()` to mitigate timing side-channel attacks.
- **Nameserver validated as IP address**: `verify()` rejects non-IP nameserver values and returns a `DCVVerifyResult` with an error instead of raising an unhandled exception.
- **`nameserver` removed from MCP tool**: `dcv_verify_challenge` no longer exposes the nameserver parameter to LLMs (SSRF risk); it remains in the Python API for testbed use.
- **MCP tools hardened**: All four DCV tools now wrap exceptions and return `{"success": False, "error": <safe message>}`; backend errors are logged server-side and never returned as raw `str(e)`. `success` key added to all responses. `readOnlyHint` and `idempotentHint` corrected.
- **`revoke()` scoped to token**: `revoke()` now requires a `token` parameter and confirms the token is present in DNS before deleting, reducing the risk of racing a concurrent challenger's record.
- **DoS guard**: `verify()` limits TXT record iteration to `MAX_CHALLENGE_RECORDS = 10` and sets `resolver.lifetime = 4.0`.
- **OS DNS cache bypassed**: `resolver.cache = None` in `verify()` prevents stale cached positives from surviving after `revoke()`.

### Fixed

- **Cloudflare TXT quoting bug**: `CloudflareBackend.create_txt_record()` was wrapping content in literal `"..."` characters, causing verification to always fail on Cloudflare zones. Content is now passed raw.
- **Async resolver**: `verify()` was calling the synchronous `dns.resolver.Resolver`, blocking the event loop. Switched to `dns.asyncresolver.Resolver` with `await`, consistent with `discoverer.py`.
- **`_parse_txt_value` quote stripping**: Strips one layer of RFC-1035-style outer quotes (Cloudflare's wrapping) before parsing. First-wins semantics for duplicate keys (was: last-wins). Bare-value token fallback removed.
- **Library-level input validation**: `issue()`, `place()`, and `revoke()` now call `validate_domain()` / `validate_ttl()` / token shape check internally; direct Python API callers get the same protection as CLI and MCP callers.
- **DCV TTL cap**: Maximum challenge validity capped at `MAX_DCV_TTL_SECONDS = 86400` (24 h) in `issue()` and `place()`, separate from the general 7-day DNS TTL cap.
- **Namespace collision**: `issue`, `place`, `revoke` exported from `core/__init__.py` as `dcv_issue`, `dcv_place`, `dcv_revoke` (matching the existing `dcv_verify` alias) to avoid collision with future top-level names.
- **All failed verifications now logged at WARNING** with domain, fqdn, and reason.
- **`--port` always validated** in `dns-aid dcv verify`, even without `--nameserver`.
- **`--json` output** added to `dns-aid dcv place` and `dns-aid dcv revoke`.
- **`dns-aid dcv revoke`** now accepts a required `TOKEN` argument.
- **`expiry=` datetime normalization**: `_build_txt_value` calls `.astimezone(UTC)` defensively to reject naive datetimes. Python 3.11 native `fromisoformat()` used for parsing (no `.replace("Z", "+00:00")` workaround).

### Tests

- 46 unit tests (was: 25) — added regression test for every confirmed exploit and every previously untested code path: missing expiry, malformed expiry, `expiry=never`, bare-string token, invalid nameserver, Cloudflare-quoted records, bnd-req enforcement, `MAX_CHALLENGE_RECORDS` guard, multi-string TXT records, multi-record iteration (expired-then-valid), backend raise on `place()` and `revoke()`, token shape validation.
- All `verify()` tests updated from `dns.resolver.Resolver` patch to `dns.asyncresolver.Resolver` with `AsyncMock`.

## [0.19.0] - 2026-05-11

> SDK Search Wrapper — extends the SDK with two coherent search surfaces: in-memory
> filters on Path A `discover()` for already-fetched agents, and a new opt-in Path B
> `AgentClient.search()` for cross-domain queries against a configured directory backend.

### Added

#### Path B (new) — cross-domain search via opt-in directory backend

- **`AgentClient.search(...)` method**: GET `{directory_api_url}/api/v1/search` and return a typed
  `SearchResponse`. Supports filters `q`, `protocol`, `domain`, `capabilities`, `min_security_score`,
  `verified_only`, `intent`, `auth_type`, `transport`, `realm`, `limit`, `offset`. Maps every
  failure mode to a typed exception so callers can dispatch on `DirectoryConfigError`,
  `DirectoryAuthError`, `DirectoryRateLimitedError`, `DirectoryUnavailableError`.
- **New typed models** in `dns_aid.sdk.search`:
  - `SearchResponse` — query echo, ranked results, pagination state, `has_more` /
    `next_offset` helpers.
  - `SearchResult` — agent + relevance score + trust attestation + optional provenance.
  - `TrustAttestation` — `security_score` / `trust_score` / `popularity_score` /
    `trust_tier` / `safety_status` / per-signal verification flags
    (`dnssec_valid` / `dane_valid` / `svcb_valid` / `endpoint_reachable` /
    `protocol_verified`) / `threat_flags` / `breakdown` / `badges`.
  - `Provenance` — `discovery_level`, `first_seen`, `last_seen`, `last_verified`,
    `company`. All faithful mirrors of the directory's
    `dns_aid_directory.api.schemas.AgentResponse` flat shape.
- **`dns-aid search` CLI subcommand**: every Path B filter as a flag with
  human-readable + `--json` output, exit codes per BSD `sysexits.h` (75 transient,
  77 auth, 78 config).
- **`search_agents` MCP tool**: structured `success: true/false` envelope (never raises
  to the transport); error classes `directory_not_configured`,
  `directory_unavailable`, `directory_rate_limited`, `directory_auth_failed`,
  `invalid_arguments` map 1:1 with SDK exceptions.
- **Wire-shape adapter** (`dns_aid.sdk.client._adapt_search_payload`): translates the
  directory's flat `AgentResponse` into the SDK's typed nested objects. Lifts trust +
  provenance signals, derives `target_host` from `endpoint_url`, splits comma-separated
  `bap` strings into lists, strips explicit nulls so Pydantic defaults apply. Localizes
  every wire-shape quirk in one place — directory schema drift only requires updating
  this helper.
- **`SDKConfig.directory_api_url`** field + `DNS_AID_SDK_DIRECTORY_API_URL` env var.
  Existing `telemetry_api_url` continues to work as a deprecation alias and emits one
  `DeprecationWarning` per process; when both are set, `directory_api_url` wins.
- **`SDKConfig.resolved_directory_url`** property — single source of truth that
  `search()`, `fetch_rankings()`, and the telemetry signal push all read from.

#### Path A (extension) — in-memory filters on already-fetched agents

- **`discover(...)` filter kwargs** (all keyword-only, all default `None`/`False`,
  no behavior change for existing callers): `capabilities`, `capabilities_any`,
  `auth_type`, `intent`, `transport`, `realm`, `min_dnssec`, `text_match`,
  `require_signed`, `require_signature_algorithm`. Implementation in
  `dns_aid.core.filters.apply_filters` — pure-function predicates over already-enriched
  `AgentRecord` lists. Path A's per-domain agent set is small (<50 typical), so
  list-comprehension filtering is the right tool over a query language or DSL.
- **`dns-aid discover` CLI flags** for every filter kwarg: `--capabilities`,
  `--capabilities-any`, `--auth-type`, `--intent`, `--transport`, `--realm`,
  `--min-dnssec`, `--text-match`, `--require-signed`, `--require-signature-algorithm`.
- **`discover_agents_via_dns` MCP tool** extended with the same filter args.
- **AgentRecord fields**: `dnssec_validated: bool`, `signature_verified: bool | None`,
  `signature_algorithm: str | None` populated by the discoverer's existing JWS
  verification path so the new `--require-signed` and `--min-dnssec` filters have a
  record-level signal to evaluate.

#### Composition pattern (zero-trust)

- **`search()` (Path B) → `discover(domain, name=, require_signed=True)` (Path A)**:
  documented in API reference and demonstrated end-to-end against the live
  `api.example.com` + `highvelocitynetworking.com` fixtures. Path B is opt-in
  convenience; Path A re-verification is the authoritative trust gate.

### Changed

- **`dns-aid discover --name X`** now case-insensitive (DNS labels are case-insensitive
  per RFC 1035). Previously a no-op when used without `--protocol` because the substrate
  fall-through would full-zone-walk and the post-filter never ran. Both bugs fixed.
- **`SearchResponse.query`** is `str | None` (the directory's echoed `q` string), not
  a structured object. The previously-planned `SearchQuery` echo class was removed —
  the directory just echoes a string.
- **`SearchResult.score`** drops the `<= 1.0` ceiling. Directory uses raw scores
  (e.g. 39.2) — no client-side normalization.

### Security

- **`validate_fetch_url` rejects URLs with userinfo** (`https://user:pass@host`).
  Prevents accidental credential leaks via logs / error messages. New
  `redact_url_for_log` helper in `dns_aid.utils.url_safety` for defense-in-depth on
  any code path that logs the raw user-supplied URL.
- **`AgentClient.search()` disables HTTP redirects** (`follow_redirects=False`).
  Closes a redirect-based SSRF: without this guard, a directory returning
  `Location: https://internal.local` would have bypassed the SSRF check on the
  initial URL. 3xx responses now surface as `DirectoryUnavailableError(UnexpectedRedirect)`.
- **Response size guard** in `AgentClient.search()`: caps response body at 10 MiB.
  A misbehaving directory (forgot pagination, returned an oversized page) is rejected
  with `DirectoryUnavailableError(ResponseTooLarge)` before reaching the JSON parser.
- **`AgentClient.search()` skip-and-log adapter**: directory records lacking a
  derivable `target_host` (no `endpoint_url`, no pre-set `target_host`) are dropped
  rather than synthesized. The SDK never invents endpoint data a caller might invoke.
  Drops are logged at WARN with full agent identity (`fqdn`, `name`, `domain`); the
  `total` field is adjusted so paginators stay arithmetically consistent.

### Deferred

- **SDK auth on outbound directory calls** — `search()`, `fetch_rankings()`, and the
  telemetry signal push currently make anonymous requests. Phase 5.6's `AuthHandler`
  infrastructure is not yet wired into directory-side calls. Tracked in
  `docs/impl/phase-5.6.1-sdk-directory-auth.md` in the main DNS-AID repo. The live
  directory at `api.example.com` does not currently require auth, so this is
  non-blocking; landing it before private/internal-tenant search filters (per
  Phase 10) becomes a hard requirement.
- **Path B JWS / signature filtering** — directory does not yet expose per-agent
  `sig` / `key_algorithms` columns. Out of scope for this slice; Path A
  `--require-signed` is fully functional today.

### Notes

- 1484 unit + parity + integration tests pass on this branch.
- `mypy` clean across 79 source files; ruff + ruff-format clean on all touched
  files; `bandit` reports 0 new findings.
- Live integration verified end-to-end against `https://api.example.com/api/v1/search`
  and the `highvelocitynetworking.com` Route 53 zone — SDK / CLI / MCP / Path B → Path A
  composition all green.
- Backwards compatibility preserved: every existing `discover()`, `dns-aid discover`,
  and `discover_agents_via_dns` MCP-tool caller produces identical results when no
  new filter kwargs are passed.

## [0.18.6] - 2026-05-08

### Security

- **`python-multipart` floor raised to `>=0.0.27`** in both `[project.optional-dependencies] api` and the `all` extra. Patches **CVE-2026-42561 / GHSA-pp6c-gr5w-3c5g** (high severity) — "Denial of Service via unbounded multipart part headers". Upstream fix landed in `python-multipart 0.0.27` (PR #267 "Add multipart header limits"). The previous floor (`>=0.0.26`) only covered CVE-2026-40347; the new floor supersedes it. `uv.lock` regenerated to pull the patched version. Closes Dependabot alert #11.

### Notes

- No public API surface changes; no source code logic changes.
- PyPI users with fresh `pip install dns-aid` were already getting the patched version (since `>=0.0.26` resolves to latest). This release closes the gap for downstream consumers of this repo's `uv.lock` and prevents future lockfile regression.
- 1267 unit tests pass on the bumped version.

## [0.18.5] - 2026-05-08

### Changed

- **`src/dns_aid/core/discoverer.py`** — `_discover_via_http_index` now parallelizes per-agent SVCB walks the same way `_discover_agents_in_zone` does. Replaced the sequential `for http_agent in http_agents` loop with an `asyncio.Semaphore(20)` + `asyncio.gather(..., return_exceptions=True)` pattern, reusing the existing `_collect_agent_results` filter helper. End-state: HTTP-index-mode discovery completes in roughly `max(per-agent latency)` instead of `sum(per-agent latency)`, matching the latency profile of the DNS-zone-walk path. No behavior change for callers — every existing `TestDiscoverViaHttpIndex` case passes unchanged.

### Notes

- No public API surface changes; concurrency cap (20) intentionally matches the DNS-zone-walk ceiling so a single domain cannot fan out beyond what the existing path already permits.
- 1267 unit tests pass on the bumped version.

## [0.18.4] - 2026-04-25

### Changed

- **`README.md` DNS Backends table corrected and expanded.** Marked Infoblox NIOS as `✅ Production` (it had been listed as `🚧 Planned` despite being one of the most production-complete backends — 887 lines, 30 methods, full WAPI 2.13.7 integration). Added missing rows for **NS1** (now IBM Managed DNS) and **Google Cloud DNS**, both shipped as production backends. Added an "Install Extra" column showing the exact `pip install dns-aid[<extra>]` invocation for every backend. End-state: the README table now matches the actual `pyproject.toml` `[project.optional-dependencies]` declarations and the `src/dns_aid/backends/` directory.
- **`src/dns_aid/cli/init.py`** — `dns-aid init` first-run welcome examples switched from a project lead's personal demo zone to `example.com`, so the first command a new user sees is generic and not vendor-specific.
- **`src/dns_aid/mcp/server.py`** — MCP tool `domain` parameter docstring switched to `example.com` for the same reason. The docstring ships in the `.mcpb` bundle and surfaces in Claude Desktop's tool catalog.

### Added

- **PyPI `Programming Language :: Python :: 3.13` classifier.** CI already tests on 3.13 and the README badge declares 3.13 support; the PyPI Trove classifier list now reflects this so PyPI search and downstream tooling see the full version-support range.
- **PyPI `[project.urls]`: Issues + Security entries.** PyPI surfaces these as labeled links in the project sidebar (`Issues = .../issues`, `Security = .../security/policy`).
- **`CODEOWNERS` updated for two-maintainer reality.** Now distributes review responsibility between the two current maintainers per subsystem: core protocol engine and governance docs require both; `src/dns_aid/sdk/policy/` is led by the policy/standards maintainer.

### Notes

- No public API surface changes, no source code logic changes; all changes are docstrings, package metadata, examples, and ownership/governance.
- 1267 unit tests pass on the bumped version. Manifest passes `npx @anthropic-ai/mcpb validate`.

## [0.18.3] - 2026-04-25

### Added

- **`NOTICE` file** — Apache 2.0 attribution notice listing copyright holders and Infoblox as the original developing organization.

### Changed

- **`MAINTAINERS.md`** — corrected project lead name (Ivan → Igor) and affiliation (Independent → Infoblox) for accurate CLA/DCO traceability ahead of Linux Foundation contribution filing.
- **Sanitized example domains** — replaced `nordstrom.com` / `nordstrom.net` / `rpz.nordstrom.com` with generic `example.com` / `example.net` / `rpz.example.com` across CLI usage examples (`dns_aid.cli.main`), MCP tool docstrings (`dns_aid.mcp.server`), policy compiler/snapshot docstrings (`dns_aid.sdk.policy.compiler`, `dns_aid.sdk.policy.snapshot`), policy unit tests (`tests/unit/sdk/policy/`), and `README.md` enforcement examples. No public API or behavior changes — generic example domains better suit a public open-source reference implementation.
- **`docs/getting-started.md`** — removed dead reference to the previously deleted `nordstrom-poc.md` document.
- **`.mcpbignore`** — pruned stale `docs/nordstrom-poc.md` and `docs/demo-talking-points.md` exclusion entries (those files no longer exist in the working tree).

### Removed

- **`tests/fixtures/nordstrom-agent-governance.json`** — unused enterprise governance fixture removed (no test loaded it).

### Notes

- No public API surface changes; no source code logic changes. 254 unit tests pass across `tests/unit/sdk/policy/`, `tests/unit/cli/`, `tests/unit/mcp/`. Manifest passes `npx @anthropic-ai/mcpb validate`.
- Linux Foundation readiness work — preparatory cleanup for upstream contribution filing.

## [0.18.2] - 2026-04-25

### Added

- **Manifest privacy disclosures** — `manifest.json` now declares a `privacy_policies` array (linking to `PRIVACY.md`) and a populated `license: "Apache-2.0"` field. Required by the Anthropic MCP Directory listing review (issue #83, items 1 and 4).
- **Manifest `user_config` block** — declares 17 backend configuration entries (DNS_AID_BACKEND, DNS_AID_POLICY_MODE, Infoblox NIOS, Cloudflare, NS1, Google Cloud DNS, AWS Route 53, RFC 2136 DDNS) with `title`, `description`, `required: false`, and `sensitive: true` flags as appropriate. All entries are referenced from `server.mcp_config.env` via `${user_config.*}` so Claude Desktop prompts users for the relevant credentials at install time and stores secrets via the OS keychain. Closes Anthropic MCP Directory review item 2.
- **In-response telemetry disclosure in `PRIVACY.md`** — new "In-response telemetry field" section documents the exact `{latency_ms: float, status: str}` dict returned by `call_agent_tool` and `send_a2a_message` when the optional Infoblox SDK is installed. Distinguished from the opt-in remote telemetry channels (`DNS_AID_SDK_HTTP_PUSH_URL`, `DNS_AID_SDK_OTEL_ENDPOINT`, `DNS_AID_SDK_TELEMETRY_API_URL`), which remain off by default. Closes Anthropic MCP Directory review item 3.

### Changed

- **`.mcpb` bundle composition tightened** — `.mcpbignore` now restricts the bundle to runtime code plus user-facing documentation. Development tooling, IDE/agent metadata (`.specify/`, `.claude/`, `CLAUDE.md`, `GEMINI.md`, `AGENTS.md`), and Spec Kit planning artifacts (`specs/`) are excluded. Bundle size: 101 files / 339 KB (was 168 / 490 KB).

### Removed

- **`docs/nordstrom-poc.md`** — internal customer POC document removed from the public open-source repository.

### Internal

- `*.mcpb` added to `.gitignore` so build artifacts no longer surface in `git status`.

### Notes

- No public API surface changes; no source code changes. Manifest passes `npx @anthropic-ai/mcpb validate`. 1267 unit tests pass on the bumped version.

## [0.18.1] - 2026-04-25

### Security

Patch release rolling up the security work landed since v0.18.0. Closes 9 Dependabot pip-ecosystem alerts and 3 high-severity GitHub code-scanning findings. No public API changes.

#### Dependabot — direct dep bumps (PR #85)

- `python-dotenv>=1.2.2` — closes CVE-2026-28684 (medium) — symlink follow in `set_key`
- `cryptography>=46.0.7` — closes CVE-2026-39892 (medium) — buffer overflow on non-contiguous buffers, AND CVE-2026-34073 (low) — incomplete DNS name constraint enforcement
- `requests>=2.33.0` — closes CVE-2026-25645 (medium) — insecure temp file in `extract_zipped_paths()`
- `pytest>=9.0.3` — closes CVE-2025-71176 (medium) — vulnerable tmpdir handling

#### Dependabot — transitive dep floors (this PR)

Explicit version floors added to our `pyproject.toml` because upstream parents (`mcp`, `cyclonedx-bom`, `rich`) still pin loose constraints that include the vulnerable versions:

- `pyjwt>=2.12.0` (in `[mcp]`) — closes CVE-2026-32597 (high) — accepts unknown `crit` header extensions; pulled by `mcp[crypto]`
- `lxml>=6.1.0` (in `[dev]`) — closes CVE-2026-41066 (high) — XXE in `iterparse()`/`ETCompatXMLParser()`; pulled by `cyclonedx-bom` for SBOM generation
- `python-multipart>=0.0.26` (in `[mcp]`) — closes CVE-2026-40347 (medium) — DoS via large multipart preamble; pulled by `mcp`
- `pygments>=2.20.0` (in `[dev]`) — closes CVE-2026-4539 (low) — ReDoS in GUID regex; pulled by `rich`/`pytest`/`common-expression-language`

#### Code-scanning — high-severity findings (PR #86)

- `src/dns_aid/core/http_index.py` — fixed real defect: the `verify_ssl=False` opt-out path silently disabled TLS cert verification because the surrounding `if not verify_ssl: ssl_context = ...` block built an `ssl_context` that was never passed to httpx (dead code AND insecure). Now passes `verify=verify_ssl` directly and emits a structured warning (`http_index.tls_verification_disabled`) on every invocation that takes the opt-out, so operators can audit insecure usage. Drops the unused `import ssl`.
- `.github/workflows/release.yml` — narrowed workflow-scope `GITHUB_TOKEN` to `contents: read` (principle of least privilege); the `build` job escalates to `contents: write` + `id-token: write` only as needed for GitHub Release creation and Sigstore keyless OIDC signing.
- `.github/workflows/codeql.yml` — narrowed workflow-scope `GITHUB_TOKEN` to `contents: read`; the `analyze` job escalates to `security-events: write` only as needed for CodeQL findings upload.

### Notes

- No public API surface changes — `call_mcp_tool`, `list_mcp_tools`, `AgentClient.invoke`, `MCPProtocolHandler.invoke`, `RawResponse`, `InvocationResult`, `InvocationStatus`, `AuthHandler` all unchanged.
- 1283 unit tests pass on the bumped versions; mypy strict clean across 76 source files.
- The 6 `py/incomplete-url-substring-sanitization` code-scanning alerts in test/example files were dismissed via the code-scanning API as false positives (substring assertions used for output verification, not URL security boundary checks). The 3 NOTE-level CodeQL alerts on `mcp.py` introduced by v0.18.0 (catch-base-exception, 2× empty-except) were dismissed as `won't fix` — intentional patterns documented in source with `noqa` comments.
- A separate follow-up will address the ~50 Scorecard `Pinned-Dependencies` alerts (workflows using `actions/X@vN` instead of SHA-pinned references) — that's a strategic mass migration handled outside this release.

## [0.18.0] - 2026-04-25

### Added
- **MCP Streamable HTTP transport** (spec revision 2025-03-26 and later) — the SDK's MCP client now delegates transport to the official `mcp` Python SDK's `streamablehttp_client` and `ClientSession`, replacing the hand-rolled plain JSON-RPC POST. Modern MCP servers (AWS Bedrock AgentCore, Anthropic MCP Connector Directory listings, agentgateway-fronted servers, and other 2025-03-26+ spec-compliant targets) are now reachable end-to-end via `call_mcp_tool`, `list_mcp_tools`, and `AgentClient.invoke`.
- **Transparent legacy transport fallback** — if a target server signals it does not support the modern transport (HTTP 405/406, refused initialize via JSON-RPC -32601), the handler automatically falls back to the legacy plain JSON-RPC POST path so on-premise and pre-2025-03-26 servers keep working. Fallback decisions are logged as structured warnings (`transport.legacy_fallback`) with endpoint, reason, and modern-attempt latency so operators can track which targets need migration.
- **`dns_aid.sdk.auth._httpx_adapter`** — internal bridge that wraps existing `AuthHandler` implementations as `httpx.Auth` so they plug into the official MCP SDK without any handler-side changes. Bearer, OAuth2, mTLS, and API Key handlers continue to work unchanged.
- **`dns_aid.sdk.protocols._mcp_telemetry`** — internal per-invocation telemetry capture using `httpx` event hooks. Records latency, TTFB, response size, cost headers, TLS version, status code, and response headers across both the modern and legacy transports.
- **Public API surface contract test** (`tests/unit/sdk/test_public_api_contract.py`) — programmatic guard that asserts the signatures and return-type field sets of `MCPProtocolHandler.invoke`, `call_mcp_tool`, `list_mcp_tools`, `AgentClient.invoke`, `RawResponse`, `InvokeResult`, `InvocationStatus`, and `AuthHandler` are unchanged. Fails CI loudly on any unintentional drift.

### Fixed
- **`X-DNS-AID-Caller-Domain` header silent drop on the SDK code path** — the previous SDK transport built requests via `client.build_request(...)` with only `Content-Type` set; the dns-aid Layer 2 caller-identity header was added only on the legacy raw-httpx path and never on the SDK path. Layer 2 target middleware therefore could not enforce caller-identity-based policy for any user invoking through the SDK. The new transport propagates the header on every request in the session lifecycle (initialize handshake AND every subsequent tool call) on BOTH the modern and legacy fallback paths whenever `DNS_AID_CALLER_DOMAIN` is set. The header is omitted entirely (not sent as empty string) when the env var is unset or empty.
- **Opaque HTTP 406 errors against modern MCP servers** — calls to modern Streamable HTTP MCP servers (AWS Bedrock AgentCore, agentgateway-fronted targets, Anthropic Connector Directory listings) previously failed with `HTTP 406: Not Acceptable` and no remediation hint, because the SDK was sending plain `Content-Type: application/json` without `Accept: application/json, text/event-stream`. The new transport handles content negotiation correctly via the official SDK; targets that still reject negotiation get a structured error message identifying the lifecycle phase that failed and naming the remediation (legacy fallback already attempted).
- **Missing `[mcp]` extra produces a clear remediation message** — instead of an opaque `ImportError` at first use, the handler returns `RawResponse(success=False, error_type="ImportError", error_message="Missing 'mcp' extra: install dns-aid[mcp] ...")` so developers can self-serve fix the install.

### Changed
- **`dns_aid.core.invoke._invoke_raw_mcp` removed** — the legacy plain-POST helper was duplicate code after the unification; its behavior now lives inside `MCPProtocolHandler` as the transparent legacy fallback. The `_sdk_available` toggle no longer gates MCP (the modern path is always tried first; legacy fallback handles servers that need the old shape). The `_sdk_available` flag remains in place for the A2A no-SDK fallback path (out of scope for this change).
- **Existing MCP unit tests** (`tests/unit/sdk/test_mcp_handler.py` plus the AgentClient/auth/top-level tests that mock MCP via `httpx.MockTransport`) now exercise the legacy fallback path via a shared `force_legacy_mcp_fallback` fixture in `tests/unit/sdk/conftest.py`. They continue to verify the legacy path's behavior unchanged. New unit coverage for the modern path lives at `tests/unit/sdk/protocols/test_mcp_streamable.py`, fallback decision logic at `tests/unit/sdk/protocols/test_mcp_fallback.py`, and error remediation messages at `tests/unit/sdk/protocols/test_mcp_errors.py`.

### Notes
- Public API surface preserved verbatim: `call_mcp_tool`, `list_mcp_tools`, `AgentClient.invoke`, `MCPProtocolHandler.invoke`, `RawResponse`, `InvocationResult`, `InvocationStatus`, `AuthHandler` all unchanged.
- 1283 unit tests pass (mypy strict clean across 76 source files).

## [0.17.3] - 2026-04-14

### Added
- **MCP Registry listing** — added `mcp-name: io.github.dns-aid/dns-aid` tag to README for MCP Registry ownership verification.
- **MCP bundle files** — `manifest.json`, `server.json`, `.mcpbignore` for `.mcpb` packaging and registry publishing.

## [0.17.2] - 2026-04-14

### Added
- **MCP tool annotations** — all 15 MCP tools now declare `ToolAnnotations` with `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint` hints per MCP spec. Helps clients (Claude Desktop, Cursor, etc.) determine permission levels for each tool. 9 tools marked read-only, 5 write (non-destructive), 1 destructive (`delete_agent_from_dns`).
- **MCP tool titles** — all 15 tools include human-readable `title` parameter for directory listings (e.g., "Discover Agents via DNS", "Publish Agent to DNS").
- **Privacy policy** (`PRIVACY.md`) — documents data handling for Anthropic MCP Directory submission. Covers DNS query routing, opt-in SDK telemetry, credential handling, and third-party backend interactions.
- **Directory listing reference** (`docs/mcp-directory-listing.md`) — submission notes, demo prompts, and category/tag metadata for the Anthropic MCP Connector Directory.

## [0.17.1] - 2026-04-07

### Added
- **RPZ blast-radius guard** — compiler rejects broad wildcards (e.g., `*.nordstrom.net`) outside the `_agents.*` namespace by default. Prevents accidental DNS outages from overly broad RPZ rules. Override with `--allow-broad-rpz` flag on CLI commands or `allow_broad_rpz=True` on `PolicyCompiler.compile()`.
- **RPZ rollback mechanism** — `dns-aid policy rollback` command restores previous RPZ zone state from timestamped snapshots. Snapshots are automatically saved to `.dns-aid/snapshots/` before each enforce push. Supports `--dry-run` for preview.
- **Inventory report output** — `dns-aid enforce --report inventory.json` writes a JSON or CSV report of discovered agents, compiled RPZ rules, skipped rules, and warnings. Useful for auditing and compliance.
- **RPZ snapshot module** (`sdk/policy/snapshot.py`) — save, load, and list RPZ zone snapshots with zone-level filtering.
- **Shadow mode zero-WAPI-calls test** — explicit verification that shadow mode makes zero backend calls.

### Changed
- **DROP→NXDOMAIN docstring** (`nios.py`) — documents that NIOS WAPI silently converts DROP to NXDOMAIN for `record:rpz:cname` objects.
- **Shadow mode docstring** (`rpz_publisher.py`) — documents that shadow mode makes zero WAPI calls and is safe to run at any time.

## [0.17.0] - 2026-03-29

### Added
- **Policy-to-RPZ compiler** (`PolicyCompiler`) — transforms `PolicyDocument` JSON into RPZ directives (standard CNAME-based) and bind-aid directives (TXT-based with `ACTION:` and `key654xx=op:value` syntax). Supports all 16 native policy rules + CEL custom rules. Domain-based CEL patterns (endsWith, ==, !=) compile to DNS zone entries; complex CEL (trust scores, tool restrictions) is skipped at Layer 0 with documented reasons and enforced at Layer 1/2 by the CEL evaluator.
- **RPZ zone writer** (`write_rpz_zone()`) — renders compilation results to standard RFC 8010 RPZ zone files with SOA, NS, and CNAME records. Includes audit comments and source rule tracking.
- **bind-aid zone writer** (`write_bindaid_zone()`) — renders compilation results to bind-aid policy zone files per Ingmar's BIND 9 fork format. Uses `$ORIGIN` directive, separate TXT records for ACTION and SvcParam operations.
- **SvcParam policy operations** (`svcparam_ops`) — new policy rule type for bind-aid rdata enforcement: `strip`, `require`, `validate`, `enforce`, `whitelist`, `blacklist` operations on SVCB keys.
- **Infoblox BloxOne Threat Defense integration** — full TD API support:
  - `create_or_update_named_list()` — push blocked domains as TD named lists via `/api/atcfw/v1/named_lists`
  - `bind_named_list_to_policy()` — bind named lists to security policies with action support (`action_block`, `action_log`, `action_allow`, `action_redirect`). Handles action switching (removes old rule, adds new one) without duplicates.
  - `unbind_named_list_from_policy()` — remove named list rules from policies
  - `list_security_policies()` / `get_security_policy()` — query TD policies
  - `list_named_lists()` / `delete_named_list()` — manage named lists
- **Infoblox NIOS RPZ support** — WAPI methods for on-prem RPZ:
  - `create_rpz_cname_record()` — create/update `record:rpz:cname` entries
  - `delete_rpz_cname_record()` / `list_rpz_cname_records()` — manage RPZ records
  - `ensure_rpz_zone()` — create RPZ zones (`zone_rp`) if needed
- **CLI `policy` sub-app** — `dns-aid policy compile` (generate RPZ/bind-aid zone files), `dns-aid policy show` (compilation report with tables)
- **CLI `enforce` command** — full pipeline: discover agents → compile policy → generate zones → push to Infoblox TD. Supports `--mode shadow` (dry run), `--mode enforce` (live push), `--td-action` (block/log/allow/redirect), `--td-policy-id` (target specific policy), `--auto-policy` (fetch policy_uri from discovered agents' SVCB records), `--output-dir` (write zone files).
- **MCP tools** — 4 new tools:
  - `compile_policy_to_rpz` — compile policy JSON to RPZ + bind-aid zone content
  - `publish_rpz_zone` — compile + push to TD with security policy binding, supports `td_action` and `td_policy_id` params
  - `list_rpz_rules` — query TD named lists and security policies
  - `list_td_security_policies` — list all TD security policies
- **RPZ deduplication** — compiler removes duplicate directives (same owner+action from native rules + CEL) with warnings
- **Test fixtures** — `sample-policy.json` (general) and `nordstrom-agent-governance.json` (enterprise governance scenario with CEL rules and SvcParam ops)
- **Nordstrom POC documentation** (`docs/nordstrom-poc.md`) — end-to-end deployment guide with dual MCP server architecture, CEL enforcement diagrams, TD action options, and before/after framing

### Changed
- **CEL compiler patterns** — now recognizes both evaluator-convention (`!endsWith`, `!=`) and positive forms (`endsWith`, `==`) for domain-based CEL rules. Both produce the same RPZ output.
- **`__init__.py` exports** — `dns_aid.sdk.policy` now exports all compiler types: `PolicyCompiler`, `CompilationResult`, `RPZDirective`, `RPZAction`, `BindAidDirective`, `BindAidAction`, `BindAidParamOp`, `SkippedRule`, `write_rpz_zone`, `write_bindaid_zone`

## [0.16.0] - 2026-03-28

### Added
- **NS1 (IBM) DNS backend** — new `NS1Backend` for the NS1 REST API v1 with API key authentication (`X-NSONE-Key`). Supports SVCB + TXT record CRUD with PUT/POST upsert semantics, zone caching, `list_zones`, and efficient single-record lookup. Native private-use SVCB key support (no demotion to TXT). Configured via `NS1_API_KEY` and optional `NS1_BASE_URL` env vars. 48 unit tests.

### Changed
- **Base class `supports_private_svcb_keys` property** — three-state: `True` (native support, NS1/NIOS), `False` (demote to TXT, Route53/Cloudflare/CloudDNS/BloxOne), `None` (auto-detect, DDNS — tries native first, falls back to demotion if server rejects). Eliminates duplicated `publish_agent()` overrides.

## [0.15.0] - 2026-03-24

### Added
- **Tool-level CEL context** — `request.tool_name` field in PolicyContext enables CEL rules that distinguish MCP tools (e.g., block `delete_user` but allow `read_user`). For MCP, extracted from `arguments["name"]` on `tools/call`; for A2A, the method itself is the tool name; for HTTPS, empty string.
- **Agent-aware circuit breaker** — tracks consecutive failures per agent FQDN with a CLOSED → OPEN → HALF_OPEN → CLOSED state machine. Configurable via `DNS_AID_CIRCUIT_BREAKER`, `DNS_AID_CIRCUIT_BREAKER_THRESHOLD` (default 5), `DNS_AID_CIRCUIT_BREAKER_COOLDOWN` (default 60s). Disabled by default.
- **Circuit state in CEL** — `request.target_circuit_state` field enables policy rules like `request.target_circuit_state != "open"` to combine circuit health with trust/identity checks.
- **Middleware tool_name extraction** — Layer 2 middleware (`DnsAidPolicyMiddleware`) extracts `tool_name` from JSON-RPC body for MCP `tools/call` requests, enabling target-side tool-level governance.

## [0.14.5] - 2026-03-23

### Fixed
- **Version drift eliminated** — `__version__` now derived from `importlib.metadata.version("dns-aid")` instead of a hardcoded string. Single source of truth is `pyproject.toml`. Fixes the 0.14.3→0.14.4 sync miss where `__init__.py` was stale while pyproject.toml and CITATION.cff were correct.

### Improved
- **CEL evaluator: missing context fields** — `caller_id`, `intent`, and `tls_version` from PolicyContext are now exposed to CEL expressions as `request.caller_id`, `request.intent`, `request.tls_version`.
- **CEL evaluator: negative compilation cache** — invalid expressions are cached after first failure, preventing repeated compile errors and log spam on every request from attacker-crafted policy documents.
- **CEL schema: `Literal` type for effect** — `CELRule.effect` uses `Literal["deny", "warn"]` instead of `str` + validator for better type safety and cleaner Pydantic error messages.
- **CEL evaluator: `backend_name` property** — exposes which CEL backend is active (`_RustBackend` or `_PythonBackend`) for telemetry and debugging.

## [0.14.4] - 2026-03-22

### Added
- **CEL custom rules in PolicyEvaluator** — policy documents can now include `cel_rules` with Common Expression Language expressions for flexible access control (HTTP method rules, trust score thresholds, geo-sanctions, etc.) without hardcoding. Policy version `"1.1"` support.
- **Dual CEL backend** — Rust-based `common-expression-language` (~2µs/eval, 93x faster) with automatic fallback to pure-Python `cel-python` (~200µs/eval). Optional dependency: `pip install dns-aid[cel]`.
- **CEL security hardening** — bounded compilation cache (256 entries FIFO), max 64 rules per document, regex-validated rule IDs, 2048-char expression limit, non-boolean return type warnings. Both backends use RE2 (linear-time regex, ReDoS-safe). Fail-open on all error paths.
- **CELRuleEvaluator** — thread-safe evaluator with per-instance compilation cache, backend abstraction protocol, and `request.*` namespace for PolicyContext field access with None→zero-value coercion.

## [0.14.3] - 2026-03-22

### Fixed
- **Auth bypass in invoke.py** — MCP server and CLI invocation paths now thread auth_type, auth_config, credentials, and policy_uri through to AgentClient.invoke(). Previously, invoke.py built synthetic AgentRecords that discarded all auth/policy metadata from DNS discovery, causing requests to go out unsigned.
- **ResolvedAgent preserves AgentRecord** — DNS discovery results now carry the full AgentRecord through the resolution chain, preserving auth and policy metadata for the SDK invocation path.
- **Raw httpx path sends X-DNS-AID-Caller-Domain** — the fallback path (SDK not installed) now sends the caller domain header from DNS_AID_CALLER_DOMAIN env var, enabling Layer 2 target-side domain matching.

## [0.14.2] - 2026-03-22

### Added
- **DnsAidPolicyMiddleware** — target-side ASGI middleware (Layer 2) for mandatory policy enforcement. Extracts method from JSON-RPC body (not spoofable header), verifies mTLS cert domain against claimed caller, sliding-window rate limiting with LRU eviction. Returns `X-DNS-AID-Policy-Result` header on every response.
- **MCP server policy guard** — `check_target_policy()` pre-invocation check for `call_agent_tool` and `send_a2a_message`. Accepts `policy_uri` parameter from discovery flow.
- **`policy/guard.py`** — standalone policy guard module for MCP server with module-level evaluator (shared cache).
- **E2E integration tests** — 12 tests against real HTTP policy server covering Layer 1 strict/permissive/disabled, Layer 2 allow/deny/permissive/rate-limit/mTLS/method-from-body, and MCP guard.

## [0.14.1] - 2026-03-22

### Added
- **PolicyEvaluator** — fetch, cache, and evaluate all 16 policy rules with layer-aware filtering. SSRF-safe fetch (64KB max, 3s timeout, content-type validation). TTL-based cache with asyncio.Lock.
- **SDKConfig policy extensions** — `policy_mode` (disabled/permissive/strict), `policy_cache_ttl`, `caller_domain` with env var support
- **InvocationSignal policy fields** — 7 new fields for bidirectional enforcement visibility: `policy_enforced`, `policy_mode`, `policy_result`, `policy_violations`, `policy_version`, `policy_fetch_time_ms`, `target_policy_result`
- **AgentClient.invoke() policy gate** — Layer 1 pre-flight check between auth resolution and handler.invoke(). Strict mode raises `PolicyViolationError`. Permissive mode logs warning. Disabled skips with zero overhead. Captures `X-DNS-AID-Policy-Result` response header.

### Fixed
- **RULE_ENFORCEMENT_LAYERS** — `rate_limits` now includes CALLER (L1=warn per spec). `geo_restrictions` now includes CALLER (L1=partial per spec).

## [0.14.0] - 2026-03-22

### Added
- **Phase 6 Policy Foundation** — new `dns_aid.sdk.policy` package with:
  - `PolicyDocument` Pydantic schema with all 16 policy rule types
  - `PolicyRules`, `RateLimitConfig`, `AvailabilityConfig` models
  - `RULE_ENFORCEMENT_LAYERS` mapping with bind-aid compilation annotations (Layer 0/1/2)
  - `PolicyContext` (13 fields for caller identity and request context)
  - `PolicyResult` with violations/warnings lists
  - `PolicyViolation` model for structured rule violation reporting
  - `PolicyViolationError` exception for strict mode enforcement
  - `PolicyEnforcementLayer` enum (DNS, CALLER, TARGET)
- **Granular DNSSEC validation** — `DNSSECDetail` model with algorithm, strength rating, chain depth, NSEC3 presence, AD flag
- **Granular TLS validation** — `TLSDetail` model with TLS version, cipher suite, cert validity, days remaining, HSTS
- **`_check_dnssec_detail()`** — extracts algorithm from DNSKEY records, walks DNS tree for chain depth and NSEC3
- **`_check_tls()`** — probes endpoint for TLS version, cipher suite, certificate properties, HSTS header

## [0.13.6] - 2026-03-22

### Security
- **Streaming size guards** — replaced post-buffer `len(resp.content)` checks with true streaming byte-counted reads via `safe_fetch_bytes()`. Oversized payloads are now aborted mid-stream — they never fully land in memory. Applies to `fetch_agent_card` (1MB), `fetch_cap_document` (256KB), and `_fetch_agent_json_auth` (100KB). `Content-Length` is checked as fast-path reject; stream byte count is the authoritative guard.
- **Credential rotation** — Cognito test client rotated. Old client `17gid5tgiv7634o57kvo9ph6mm` deleted and invalidated. Integration tests now read from `DNS_AID_TEST_COGNITO_CLIENT_ID` / `DNS_AID_TEST_COGNITO_CLIENT_SECRET` environment variables. Tests skip gracefully when env vars are absent (CI-safe).

### Added
- **`safe_fetch_bytes()`** in `dns_aid.utils.url_safety` — reusable async streaming fetch with byte-counted size enforcement, `Content-Length` fast-path, and `ResponseTooLargeError`.

## [0.13.5] - 2026-03-22

### Security
- **HTTP Message Signature bypass fixed** — `_build_signature_base()` silently signed empty strings for missing covered components. An attacker could forge requests without required headers and still produce valid signatures. Now raises `ValueError` for non-`@` components absent from the request.
- **OAuth2 SSRF protection** — `_get_token()`, `_discover_token_url()`, and the discovered `token_endpoint` from OIDC responses are now validated via `validate_fetch_url()`. Prevents credential exfiltration to internal hosts (e.g., cloud metadata at `169.254.169.254`).
- **Auth type allowlist** — `_apply_auth_from_metadata()` now validates `auth_type` against the registry before setting it on `AgentRecord`. Unknown types from malicious `agent-card.json` are rejected at discovery time with a warning.
- **Response size limits** — `fetch_agent_card()` (1MB), `fetch_cap_document()` (256KB), and `_fetch_agent_json_auth()` (100KB) now reject oversized responses before JSON parsing.

### Fixed
- **Auth error context** — `resolve_auth_handler()` failures now include the agent FQDN and `auth_type` in the error message for multi-agent debugging.
- **Telemetry push logging** — HTTP push failures in the daemon thread are now logged at `warning` level with `exc_info=True` instead of silently swallowed at `debug` level.

### Added
- **`InvocationSignal.auth_type` and `auth_applied`** — Telemetry signals now capture whether auth was applied and which type, enabling auth observability across invocations.
- **`dns_aid.invoke()` auth support** — Top-level convenience API now accepts `credentials` and `auth_handler` parameters, matching `AgentClient.invoke()`.
- **`dns_aid.AuthHandler` and `dns_aid.resolve_auth_handler`** — Auth types exported from the top-level package for discoverability.
- **`__repr__` on all auth handlers** — Useful for debugging; never includes secrets. Shows config metadata only (region, key_id, header_name, etc.).
- 21 new tests: adversarial auth type injection, SSRF to cloud metadata, signature bypass, oversized response rejection, secret leak prevention in `__repr__`, signal auth metadata propagation.

### Verified
- 870 unit tests, 28 live integration tests against AWS API Gateway (IAM/SigV4), AWS Cognito (OAuth2), httpbin.org (Bearer/API key)
- `ruff check`, `ruff format`, `mypy` — all clean

## [0.13.4] - 2026-03-20

### Fixed
- **SigV4 handler signs only content headers** — API Gateway rejects signatures when transport headers (`accept-encoding`, `connection`, `user-agent`) are in `SignedHeaders` because proxies may strip or modify them. Now only signs `Host`, `Content-Type`, `Content-Length`, and `X-Amz-Target`. Verified live against API Gateway with IAM auth.

### Verified
- Full E2E pipeline tested live: DNS discovery → `/.well-known/agent.json` fetch (unauthenticated) → `auth_type=sigv4` auto-populated → `SigV4AuthHandler` resolved → signed request → API Gateway IAM → Lambda → HTTP 200

## [0.13.3] - 2026-03-20

### Added
- **Auth metadata enrichment during discovery** — `auth_type` and `auth_config` are now automatically populated on `AgentRecord` from `.well-known/agent-card.json` (A2A authentication schemes) and `.well-known/agent.json` (DNS-AID native AuthSpec with `oauth_discovery`, `header_name`, `location`, etc.)
- **AWS SigV4 auth handler** — `SigV4AuthHandler` signs requests with AWS Signature Version 4 for agents behind VPC Lattice (`connect-class=lattice`) or API Gateway with IAM auth. Credentials resolved via standard boto3 chain. Default service: `vpc-lattice-svcs`, also supports `execute-api`.
- **Auth enrichment priority chain** — Existing auth (manual) > DNS-AID native AuthSpec > A2A authentication schemes. Never overwrites.
- **`_fetch_agent_json_auth()`** — Fetches `/.well-known/agent.json`, discriminates DNS-AID native (has `aid_version`) from A2A, extracts auth section. SSRF-protected via `validate_fetch_url()`.
- 12 auth enrichment tests, 8 SigV4 tests

### Changed
- **`_apply_agent_card()` extended** — Now extracts auth from A2A `authentication.schemes` (first scheme → `auth_type`) and from DNS-AID native `auth` in card metadata
- **`_enrich_agents_with_endpoint_paths()` extended** — Falls back to `agent.json` for richer auth when `agent-card.json` doesn't provide it
- **Registry** — `sigv4` added to auth handler factory, `http_msg_sig` now passes `algorithm` from credentials

## [0.13.2] - 2026-03-20

### Added
- **SDK auth handlers (Phase 5.6)** — Automatic authentication for agent invocations. SDK reads `auth_type` + `auth_config` from discovery metadata and applies credentials to outgoing requests.
  - `AuthHandler` ABC with `apply(request)` interface
  - `NoopAuthHandler` — pass-through (auth_type=none)
  - `ApiKeyAuthHandler` — header or query parameter injection
  - `BearerAuthHandler` — `Authorization: Bearer <token>` header
  - `OAuth2AuthHandler` — client-credentials flow with token caching, asyncio lock, OIDC discovery, `OAuth2TokenError`
  - `HttpMsgSigAuthHandler` — RFC 9421 HTTP Message Signatures with Ed25519 and **ML-DSA-65** (post-quantum, FIPS 204)
  - `resolve_auth_handler()` factory with ZTAIP canonical name aliases
- **ML-DSA-65 post-quantum signing** — `HttpMsgSigAuthHandler(algorithm="ml-dsa-65")` produces 3,309-byte FIPS 204 signatures via `pqcrypto` package. Sign+verify round-trip tested. DNS-AID is the first agent discovery protocol with PQC-ready request signing.
- **`[pqc]` optional dependency** — `pip install dns-aid[pqc]` for ML-DSA-65 support
- **`AgentRecord.auth_type` and `auth_config` fields** — Populated from agent metadata during discovery enrichment
- **Protocol handler auth integration** — MCP, A2A, HTTPS handlers use `build_request → apply → send` pattern for auth injection
- **`AgentClient.invoke()` auth support** — Accepts `credentials` dict or explicit `auth_handler` override
- 43 unit tests, 7 integration tests against AWS Cognito, httpbin.org, Google OIDC

## [0.13.1] - 2026-03-20

### Added
- **A2A card conversion helpers** — `A2AAgentCard.from_agent_record()` converts discovered DNS-AID agents to A2A cards, `to_publish_params()` builds `dns_aid.publish()` kwargs, `publish_agent_card()` one-liner publishes A2A cards to DNS. DNS label sanitization with 63-char truncation.

## [0.13.0] - 2026-03-20

### Added
- **Connection mediation SVCB params** — `connect-class` (`key65406`), `connect-meta` (`key65407`), and `enroll-uri` (`key65408`) are now first-class DNS-AID wire parameters for AppHub PSC and VPC Lattice bootstrap flows.
- **Google Cloud DNS backend** — New `CloudDNSBackend` for managing SVCB and TXT records via the Cloud DNS REST API.
- **CLI connect params** — `--connect-class`, `--connect-meta`, `--enroll-uri` flags added to `dns-aid publish`.
- **MCP connect params** — `connect_class`, `connect_meta`, `enroll_uri` added to the `publish_agent_to_dns` MCP tool.
- **Quoted-string-safe SVCB parser** — Discoverer uses `shlex.split()` for correct handling of values with spaces.

### Changed
- **Centralized SVCB private-use key demotion** — `DNSBackend` base class handles demotion of private-use keys (key65280–key65534) to TXT as `dnsaid_keyNNNNN=value`. Route 53, Cloudflare, Cloud DNS, and DDNS inherit this safe default. NIOS overrides to pass all params natively since it supports private-use keys. Adding support to a new backend only requires overriding `publish_agent()`.
- **TTL floor lowered to 30s** — Minimum TTL reduced from 60s to 30s for dynamically provisioned services.

### Fixed
- **Missing `requests` dependency** — Added `requests>=2.28.0` to the `cloud-dns` extra (required by `google-auth` transport).
- **Duplicate demotion code eliminated** — Route 53 and Cloudflare `publish_agent` overrides replaced with base class inheritance.

### Notes
- **Republish required** — Zones adopting connection mediation must republish affected records so `key65406`, `key65407`, and `key65408` appear on the wire.
- **Backend support** — NIOS: native private-use SVCB keys (intended backend for connect-* publishing). Cloud DNS, Route 53, Cloudflare, DDNS: automatic TXT demotion for private-use keys.
- **Verified against real infrastructure** — NIOS (native SVCB), Route 53 (TXT demotion), Cloud DNS (TXT demotion).
- See `docs/adr/0001-connect-mediation-wire-format.md` for the wire format decision.

## [0.12.1] - 2026-03-12

### Added
- **MCP endpoint path resolution** — DNS SVCB records provide only host:port, but MCP agents serve their JSON-RPC handler at sub-paths (e.g., `/mcp`). New `resolve_mcp_endpoint()` discovers the correct path via `/.well-known/agent.json` with `/mcp` convention fallback. Applied automatically in `call_mcp_tool()` and `list_mcp_tools()`.

### Fixed
- **MCP tool invocations failing on DNS-discovered agents** — `call_mcp_tool` and `list_mcp_tools` posted to the root URL (`/`) instead of the MCP handler path (`/mcp`), causing 404 errors for agents discovered via DNS.
- **Default A2A timeout too short** — `send_a2a_message` MCP tool default timeout increased from 30s to 60s. Agents performing multi-step analysis (DNS lookups, DNSSEC checks, TLS probing) need more than 30s.
- **LLM tool selection confusion** — Improved `list_published_agents` and `discover_agents_via_dns` tool descriptions to clarify when each should be used (managed domains with credentials vs. any public domain).

## [0.12.0] - 2026-03-12

### Added
- **`core/invoke.py` module** — Single source of truth for agent invocation (A2A messaging + MCP tool calling). CLI and MCP server now delegate to `invoke.py` instead of duplicating protocol logic. Public API: `send_a2a_message()`, `call_mcp_tool()`, `list_mcp_tools()`, `resolve_a2a_endpoint()`.
- **Discover-first invocation flow** — `send_a2a_message()` and MCP tools accept `domain` + `name` instead of requiring a raw endpoint URL. Resolution chain: DNS discovery → agent card fetch → invoke.
- **Agent card prefetch** — Before invoking, fetches `/.well-known/agent-card.json` for canonical endpoint URL and metadata (name, description, skills). Includes host mismatch protection: if the agent card's `url` hostname differs from the DNS endpoint, the DNS endpoint is used and a warning is logged.
- **`dns-aid message --domain --name` options** — Discover-first CLI flow: `dns-aid message --domain ai.infoblox.com --name security-analyzer "hello"`. Existing `--endpoint` option still supported for direct invocation.

### Changed
- **CLI commands delegate to `core/invoke.py`** — `dns-aid message`, `dns-aid call`, and `dns-aid list-tools` now call the shared invoke module instead of inlining httpx/SDK logic. Reduces code duplication and ensures consistent behavior across CLI and MCP server.
- **MCP `send_a2a_message` tool enhanced** — Now accepts `domain` + `name` parameters for discover-first invocation from Claude Desktop, in addition to the existing `endpoint` parameter.

### Fixed
- **Hardcoded 30s timeout in `_run_async()`** — The thread pool wrapper used `future.result(timeout=30)`, which killed long-running requests regardless of the user-specified timeout. Now passes the actual timeout value through.
- **Empty error strings in SDK path** — `InvokeResult.error` could be an empty string on failure. All exceptions are now wrapped in `InvokeResult` with meaningful error messages.
- **Type guards on A2A response parsing** — Response body is now validated before accessing nested fields, preventing `KeyError` and `TypeError` on unexpected A2A responses.

## [0.11.0] - 2026-03-12

### Added
- **`send_a2a_message` MCP tool** — Send messages to A2A agents directly from Claude Desktop or any MCP client. Sends standard A2A JSON-RPC `message/send` requests with automatic text extraction from response artifacts. Routes through SDK for telemetry capture when available, falls back to raw httpx.
- **`dns-aid message` CLI command** — Send a message to an A2A agent from the command line. Supports `--json` output and configurable `--timeout`.
- **`dns-aid call` CLI command** — Call a tool on a remote MCP agent via JSON-RPC `tools/call`. Accepts `--arguments` as JSON string.
- **`dns-aid list-tools` CLI command** — List available tools on a remote MCP agent via JSON-RPC `tools/list`.

### Fixed
- **A2A protocol handler JSON-RPC 2.0 compliance** — Standard A2A methods (`message/send`, `message/stream`, `tasks/get`, `tasks/cancel`, etc.) are now wrapped in a proper JSON-RPC 2.0 envelope with `jsonrpc`, `id`, and `params` fields. Previously, all methods used a flat generic payload which real A2A agents rejected. Non-standard methods retain the generic format for backward compatibility.

### Changed
- **Full agent communication parity** — All three interfaces (CLI, MCP server, Python SDK) now support both MCP tool calling and A2A messaging. Previously, only the MCP server and SDK could communicate with remote agents.

## [0.10.1] - 2026-03-06

### Fixed
- **Capability resolution priority inversion** — Agent Card skills now correctly override TXT fallback capabilities. Previously, TXT capabilities were set first in `_query_single_agent`, preventing the higher-priority `agent_card` source from taking effect during endpoint enrichment. The 4-tier chain (`cap_uri` > `agent_card` > `http_index` > `txt_fallback`) now works as documented.

## [0.10.0] - 2026-03-06

### Added
- **`ipv4_hint` / `ipv6_hint` publish parameters** — `publish()`, CLI (`--ipv4hint`, `--ipv6hint`), and MCP server now accept address hints for SVCB records (RFC 9460 SvcParamKey 4 and 6), reducing follow-up A/AAAA query round trips
- **4-tier capability resolution chain** — Capabilities now resolve with priority: SVCB `cap` URI → A2A Agent Card skills (`.well-known/agent-card.json`) → HTTP Index → TXT record fallback. New `capability_source` values: `agent_card`, `http_index`
- **Multi-format capability document parsing** — `cap_fetcher` handles three JSON formats: DNS-AID native string list, non-standard object list (`[{"name": "..."}]`), and A2A skills array (`[{"id": "...", "name": "..."}]`)
- **Single-fetch optimization** — When a `cap` URI points to an A2A Agent Card, the document is parsed once and reused as `agent_card` — no redundant HTTP fetch for `.well-known/agent-card.json`

### Changed
- **A2A Agent Card well-known path** — Changed from `/.well-known/agent.json` to `/.well-known/agent-card.json` per the A2A specification
- **`capability_source` expanded** — Now a 5-value Literal: `cap_uri`, `agent_card`, `http_index`, `txt_fallback`, `none`
- **HTTP Index capabilities** — `Capability` dataclass now carries a `capabilities: list[str]` field, merged into agent records during HTTP index discovery

## [0.9.0] - 2026-02-24

### Changed
- **SVCB key numbers moved to RFC 9460 Private Use range** — All custom SvcParamKeys migrated from the Expert Review range (65001–65010) to the Private Use range (65280–65534) per RFC 9460 Section 14.3. New mapping: cap=key65400, cap-sha256=key65401, bap=key65402, policy=key65403, realm=key65404, sig=key65405. **Breaking:** existing DNS records using the old key numbers will need re-publishing.

## [0.8.0] - 2026-02-21

### Added
- **SVCB AliasMode handling** — Discoverer follows SVCB priority-0 (AliasMode) records to resolve the canonical ServiceMode target, per RFC 9460 and IETF draft Section 4.4.2
- **SVCB ipv4hint/ipv6hint extraction** — Discoverer reads SvcParamKey 4 (ipv4hint) and 6 (ipv6hint) from SVCB records to reduce follow-up A/AAAA queries, per IETF draft Section 4.4.2
- **DANE dynamic verification notes** — `verify()` now returns context-aware `dane_note` messages: advisory-only vs full certificate matching, with DNSSEC coupling warning when DANE is present but DNSSEC is not validated
- **DANE/DNSSEC security documentation** — README now includes "Security: DNSSEC and DANE" section with TLSA 3 1 1 recommendation, security score table, and verification code examples

### Changed
- **BANDAID → DNS-AID rename** — All references to "BANDAID" and `bandaid_` updated to "DNS-AID" and `dnsaid_` across source, tests, docs, and metadata files. IETF draft reference updated from `draft-mozleywilliams-dnsop-bandaid-02` to `draft-mozleywilliams-dnsop-dnsaid-01`
- **`bap` SvcParamKey number** — Changed from `key65003` to `key65010` to match IETF draft Section 4.4.3 example. **Breaking:** existing DNS records with `key65003` for bap will need re-publishing (further updated to `key65402` in v0.9.0)

## [0.7.3] - 2026-02-19

### Added
- **`--domain` option for `dns-aid doctor`** — Explicit domain parameter across all three interfaces: CLI (`--domain`), Python (`run_checks(domain=...)`), MCP (`diagnose_environment(domain=...)`)
- Falls back to `DNS_AID_DOCTOR_DOMAIN` env var; agent discovery check is skipped if neither is set

### Changed
- **Removed hardcoded default domain** from doctor's agent discovery check — users must explicitly specify their domain

## [0.7.2] - 2026-02-18

### Fixed
- **Doctor version comparison** — Used `packaging.version.Version` for proper PEP 440 comparison instead of string `!=`, which incorrectly suggested downgrades (e.g., `0.7.1 → 0.7.0 available`)

## [0.7.1] - 2026-02-18

### Fixed
- **Rich markup escaping** — `pip install "dns-aid[mcp]"` hints in doctor output were silently consumed as Rich markup tags. Fixed with `rich.markup.escape()`
- **Shell-safe install hints** — Changed single quotes to double quotes in pip install hints for zsh/bash compatibility

## [0.7.0] - 2026-02-18

### Added
- **Structured diagnostics API** (`dns_aid.doctor`) — `run_checks()` returns `DiagnosticReport` with `CheckResult` dataclass, consumed by CLI (Rich), MCP (JSON dict), and Python
- **`diagnose_environment` MCP tool** — 10th MCP tool, returns environment diagnostics as structured dict
- **PyPI version check** — Doctor checks latest version on PyPI and warns if outdated
- **`_get_module_version()` helper** — Falls back to `importlib.metadata` for packages without `__version__` (e.g., rich)

### Changed
- **CLI doctor refactored** — Thin Rich renderer over `dns_aid.doctor.run_checks()` instead of monolithic function

## [0.6.9] - 2026-02-18

### Fixed
- **`zone_exists()` pre-flight checks** — All interfaces (CLI, Python API, MCP) now validate zone existence before destructive or listing operations. Previously, specifying a non-existent zone produced raw Python tracebacks or cryptic backend errors
- **Indexer error logging** — Changed `logger.exception` to `logger.error` in `sync_index()` for cleaner output

## [0.6.8] - 2026-02-18

### Changed
- **Centralized backend dispatch** — Single `create_backend()` factory in `backends/__init__.py` replaces 4 scattered if-elif chains in `publisher.py`, `cli/main.py`, `mcp/server.py`, and inline MCP tools. Adding a new backend now requires updating ONE place instead of four
- **`VALID_BACKEND_NAMES` frozenset** — Derived from the factory registry, used by `validate_backend()` instead of a hardcoded tuple. Impossible for backend names to drift out of sync

### Fixed
- **`validate_backend()` missing "nios"** — Hardcoded backend tuple in `utils/validation.py` did not include "nios", causing validation to reject a valid backend name. Now uses `VALID_BACKEND_NAMES` from the factory registry

## [0.6.7] - 2026-02-18

### Added
- **Infoblox NIOS WAPI backend** — Full on-premise Infoblox support via WAPI v2.13.7+ with SVCB and TXT record management, zone caching, upsert semantics, and `get_record()` override for efficient lookups. Contributed by @IngmarVG-IB (#22)
- **NIOS in CLI tooling** — `dns-aid doctor` checks NIOS credentials, `dns-aid init` offers NIOS as a backend option, `detect_backend()` auto-detects NIOS from env vars
- **NIOS pip extra** — `pip install dns-aid[nios]` for explicit dependency declaration
- **46 unit tests** for NIOS backend covering init, helpers, SVC parameter mapping, async CRUD, zone caching, error handling, and publisher integration
- **Live integration test harness** for NIOS (env-var gated with `NIOS_HOST`)

### Fixed
- **`zone_exists()` hardened across all backends** — All backends now return `False` (never raise) on any error: network failures, auth issues, misconfigured DNS views. Documented as a must-not-raise contract in `DNSBackend` base class
- **NIOS WAPI upsert** — PUT requests correctly exclude immutable fields (`name`, `view`) that WAPI rejects on update

## [0.6.6] - 2026-02-16

### Fixed
- **`dns-aid init` steps formatting** — Route 53 setup steps now read as proper standalone instructions instead of heading + indented sub-items

## [0.6.5] - 2026-02-16

### Fixed
- **Route 53 auto-detect** — Uses boto3 credential chain (`~/.aws/credentials`, IAM roles, SSO) instead of requiring `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` env vars
- **`dns-aid doctor`** — Route 53 credential check now respects boto3 session credentials
- **`detect_backend()`** — Route 53 detected via `boto3.Session().get_credentials()` for all credential sources

## [0.6.4] - 2026-02-16

### Added
- **`dns-aid init`** — Interactive setup wizard guides backend selection, shows required env vars, generates `.env` snippets
- **`dns-aid doctor`** — Non-interactive environment diagnostics (Python, deps, DNS resolution, backend credentials, optional features, `.env` config)
- **Backend registry** — Single source of truth for backend metadata (`BackendInfo` dataclass), used by CLI, MCP server, init, and doctor
- **Auto-detect backend** — `_get_backend()` now auto-detects configured backend from environment variables when no `--backend` flag or `DNS_AID_BACKEND` is set

### Changed
- **Improved `_get_backend()` error handling** — Missing deps show `pip install` hint; missing env vars show which vars + setup steps; no backend configured suggests `dns-aid init`
- **MCP server `_get_dns_backend()`** — Uses backend registry, returns clear error dicts, supports auto-detect

### Fixed
- **mypy type errors** in `_get_backend()` backend class assignment
- **bandit B105 false positives** on backend description strings

## [0.6.3] - 2026-02-16

### Added
- **PyPI Publishing** — Release workflow now publishes to PyPI via OIDC trusted publisher (no API tokens)
- **Cloudflare & DDNS install extras** — `pip install dns-aid[cloudflare]` and `pip install dns-aid[ddns]`

### Changed
- **pip-audit** — Kept non-strict until first PyPI publish lands
- **Release artifacts** — Updated RELEASE.md to document Sigstore signatures, SBOM, and PyPI package

## [0.6.2] - 2026-02-12

### Changed
- **Documentation Cleanup** — Removed references to server-side modules not present in dns-aid-core: Agent Directory submission, crawler pipeline, Kubernetes controller, database schema, and production telemetry endpoints
- **SDK Telemetry Docs** — Clarified HTTP push and community rankings as optional client-side features with user-configured endpoints

### Notes
- No functional code changes — documentation-only release aligning docs with actual dns-aid-core scope

## [0.6.1] - 2026-02-12

### Added
- **SPDX License Headers** — All 88 Python source and test files carry `SPDX-License-Identifier: Apache-2.0`
- **DCO File** — Developer Certificate of Origin text at repository root
- **GitHub Templates** — PR template with checklist, issue templates for bug reports and feature requests
- **Changelog URL** — Added to `[project.urls]` in pyproject.toml

### Changed
- **Neutral Branding** — Removed all personal domain references (`example.com`, `highvelocitynetworking.com`) from source, docs, and examples; replaced with `example.com` (RFC 2606)
- **Repository URLs** — All URLs now point to `infobloxopen/dns-aid-core` (pyproject.toml, Dockerfile, CHANGELOG, docs)
- **Telemetry Push URL** — MCP server default is now `None`; configured via `DNS_AID_SDK_HTTP_PUSH_URL` env var
- **AWS Zone ID** — Docstring examples use `ZEXAMPLEZONEID` placeholder instead of real zone ID

### Notes
- No functional code changes — this release is purely governance, compliance, and branding cleanup for Linux Foundation submission

## [0.6.0] - 2026-02-12

### Added
- **DNSSEC Enforcement** — `discover(require_dnssec=True)` checks the AD flag and raises `DNSSECError` if the response is unsigned
- **DANE Full Certificate Matching** — `verify(verify_dane_cert=True)` connects via TLS and compares the peer certificate against TLSA record data (SHA-256/SHA-512, full cert or SPKI selector)
- **Sigstore Release Signing** — Wheels, tarballs, and SBOMs are signed with Sigstore cosign (keyless OIDC) in the release workflow; `.sig` and `.pem` attestation files attached to GitHub Releases
- **Environment Variables Reference** — Documented all env vars (core, SDK, backend-specific) in `docs/getting-started.md`
- **Experimental Models Documentation** — Marked `agent_metadata` and `capability_model` modules as experimental with status docstrings

### Fixed
- **Route53 SVCB custom params** — Route53 rejects private-use SvcParamKeys (`key65400`–`key65405`). The Route53 backend now demotes custom DNS-AID params to TXT records with `dnsaid_` prefix, keeping the publish working without data loss
- **Cloudflare SVCB custom params** — Same demotion applied to the Cloudflare backend
- **CLI `--backend` help text** — Now lists all five backends (route53, cloudflare, infoblox, ddns, mock) instead of just "route53, mock"
- **SECURITY.md contact** — Updated from placeholder LF mailing list to interim maintainer email
- **Bandit config** — Migrated from `.bandit` INI to `pyproject.toml` `[tool.bandit]` for newer bandit compatibility
- **CLI ANSI escape codes** — Stripped Rich/Typer ANSI codes in test assertions for Python 3.13 compatibility

### Notes
- BIND/DDNS backends natively support custom SVCB params (`key65400`–`key65405`) — no demotion needed
- DNSSEC enforcement defaults to `False` (backwards compatible)
- DANE cert matching defaults to `False` (advisory TLSA existence check remains the default)

## [0.5.1] - 2026-02-05

### Fixed
- **Security scan compliance** — Replaced AWS example key patterns in tests for Wiz/SonarQube compatibility
- **Code quality** — Removed unused imports flagged by static analysis

### Added
- **Dependabot** — Automated dependency updates for pip and GitHub Actions
- **Pre-commit hooks** — Ruff linting/formatting + MyPy type checking on commit
- **Makefile** — Standard development commands (`make test`, `make lint`, etc.)
- **requirements.lock** — Reproducible builds with pinned dependencies

## [0.5.0] - 2026-02-05

### Added
- **A2A Agent Card Support** (`src/dns_aid/core/a2a_card.py`)
  - Typed dataclasses: `A2AAgentCard`, `A2ASkill`, `A2AAuthentication`, `A2AProvider`
  - `fetch_agent_card()` — fetches from `/.well-known/agent-card.json`
  - `fetch_agent_card_from_domain()` — convenience wrapper
  - `card.to_capabilities()` — converts A2A skills to DNS-AID capability format
  - Discovery automatically attaches `agent_card` to discovered agents

- **JWS Signatures** (`src/dns_aid/core/jwks.py`)
  - Application-layer verification alternative to DNSSEC (~70% of domains lack DNSSEC)
  - `generate_keypair()` — creates EC P-256 (ES256) key pairs
  - `export_jwks()` — exports public key as JWKS for `.well-known/dns-aid-jwks.json`
  - `sign_record()` — signs SVCB record payload, adds `sig` parameter
  - `verify_record_signature()` — fetches JWKS and verifies signature
  - CLI: `dns-aid keys generate`, `dns-aid keys export-jwks`
  - Optional `[jws]` extra: `pip install dns-aid[jws]`

- **SDK Package** (`src/dns_aid/sdk/`)
  - `AgentClient` — discover + invoke agents with automatic protocol handling
  - Protocol handlers: `A2AProtocolHandler`, `MCPProtocolHandler`, `HTTPSProtocolHandler`
  - Ranking: `AgentRanker` with pluggable strategies (latency, success rate, round-robin)
  - Signals: `SignalCollector` tracks invocation metrics (latency, errors, retries)
  - Telemetry: OpenTelemetry integration via optional `[otel]` extra

### Changed
- `Protocol` enum now uses `StrEnum` (Python 3.11+) instead of `(str, Enum)`
- `AgentRecord` now has `agent_card` field (populated during discovery enrichment)
- Discovery enrichment uses typed `fetch_agent_card()` instead of raw dict parsing
- Development status upgraded to "Beta" in package classifiers

### Dependencies
- New optional `[jws]` extra: `cryptography>=41.0.0`
- New optional `[otel]` extra: `opentelemetry-api>=1.20.0`, `opentelemetry-sdk>=1.20.0`
- New optional `[sdk]` extra: (no additional deps, uses core httpx)

## [0.4.9] - 2026-02-02

### Fixed
- **Discovery now uses TXT index instead of hardcoded name probing**
  - `dns-aid discover` queries `_index._agents.{domain}` TXT record via DNS to find all agents
  - Falls back to hardcoded common name probing only when no TXT index exists
  - Previously only found agents whose names matched a hardcoded list (missed most agents)

- **`dns-aid index list` works without AWS credentials**
  - Falls back to direct DNS TXT query when Route 53 backend API is unavailable
  - Previously silently returned "No index record found" without backend credentials

### Added
- `read_index_via_dns()` function in `indexer.py` — reads TXT index via dnspython resolver (no backend needed)

## [0.4.8] - 2026-01-27

### Added
- **DNS-AID Custom SVCB Parameters (IETF Draft Alignment)**
  - `cap` — URI to capability document (HTTPS endpoint for rich capability metadata)
  - `cap-sha256` — Base64url-encoded SHA-256 digest of capability descriptor for integrity checks
  - `bap` — Supported bulk agent protocols with versioning (e.g., `mcp/1,a2a/1`)
  - `policy` — URI to agent policy document (jurisdiction/compliance signaling)
  - `realm` — Multi-tenant scope identifier for federated agent environments
  - New `AgentRecord` fields: `cap_uri`, `cap_sha256`, `bap`, `policy_uri`, `realm`
  - Updated `to_svcb_params()` to include custom params when present (backwards compatible)
  - CLI options: `--cap-uri`, `--cap-sha256`, `--bap`, `--policy-uri`, `--realm`
  - MCP server: publish and discover tools support all DNS-AID custom params
  - Discovery priority: SVCB `cap` URI → fetch capability document → TXT fallback

- **Capability Document Fetcher** (`src/dns_aid/core/cap_fetcher.py`)
  - Fetch and parse agent capability documents from `cap` URI
  - Returns structured `CapabilityDocument` with capabilities, version, description, use_cases
  - Graceful fallback to TXT record capabilities on fetch failure
  - 12 unit tests covering success, failure, timeout, and malformed responses

- **Discovery Capability Source Transparency**
  - `capability_source` field on discovered agents: `cap_uri`, `txt_fallback`, or `none`
  - JSON output includes `cap_uri`, `cap_sha256`, `bap`, `policy_uri`, `realm` when present

- **HTTP Index Capabilities + Capability Document Endpoint**
  - HTTP index now includes `capabilities` list inline per agent (e.g., `["travel", "booking", "reservations"]`)
  - New `/cap/{agent-name}` endpoint serves per-agent capability documents as JSON
  - Flow Visualizer HTTP Index tab now shows capabilities in step cards and summary table
  - Capability document format: capabilities, version, description, protocols, modality

### Changed
- Discovery flow now tries SVCB `cap` URI first, falls back to TXT capabilities
- `bap` field uses versioned protocol identifiers (`mcp/1` instead of bare `mcp`)
- HTTP Index discovery now extracts and displays agent capabilities from index JSON
- Flow Visualizer summary table for HTTP mode includes Capabilities column

## [0.4.1] - 2026-01-20

### Added
- **HTTP Index Discovery (ANS-Compatible)**
  - New `use_http_index` parameter for `discover()` function
  - Supports ANS-style HTTP index endpoint: `https://_index._aiagents.{domain}/index-wellknown`
  - Falls back to well-known paths: `/.well-known/agents-index.json`, `/.well-known/agents.json`
  - Richer metadata support: descriptions, model cards, modality, costs
  - CLI flag: `dns-aid discover example.com --use-http-index`
  - MCP tool parameter: `discover_agents_via_dns(..., use_http_index=True)`
  - New core module: `src/dns_aid/core/http_index.py`
  - 29 unit tests for HTTP index functionality
  - Demo Lambda handler for workshop demonstrations

- **DDNS Backend (RFC 2136)**
  - New `DDNSBackend` for universal DNS server support
  - Works with BIND9, Windows DNS, PowerDNS, Knot DNS, and any RFC 2136 compliant server
  - TSIG authentication support with multiple algorithms (hmac-sha256, sha384, sha512, sha224, md5)
  - Key file loading support (BIND key file format)
  - Full DNS-AID compliance with ServiceMode SVCB records
  - Docker-based BIND9 integration tests
  - Documentation and examples for on-premise DNS deployments

## [0.3.1] - 2026-01-16

### Fixed
- **httpx Client Event Loop Bug** (Cloudflare & Infoblox backends)
  - Fixed "Event loop is closed" error when CLI runs sequential async operations
  - Affects `publish` → auto-index update and `delete` → auto-index update flows
  - Root cause: httpx.AsyncClient cached across multiple `asyncio.run()` calls
  - Fix: Track event loop ID and recreate client when loop changes

## [0.3.0] - 2026-01-16

### Added
- **Agent Index Management** (`_index._agents.*` TXT records)
  - New `dns-aid index list <domain>` command to view agents in a domain's index
  - New `dns-aid index sync <domain>` command to sync index with actual DNS records
  - Automatic index updates on `publish` (creates/updates index record)
  - Automatic index removal on `delete` (removes agent from index)
  - `--no-update-index` flag for publish/delete to skip index updates
  - RFC draft Section 3.2 compliant: enables single-query discovery
  - Index format: `_index._agents.{domain}. TXT "agents=name1:proto1,name2:proto2,..."`

- **MCP Server Index Tools**
  - New `list_agent_index` tool to view domain's agent index
  - New `sync_agent_index` tool to rebuild index from DNS records
  - Added `update_index` parameter to `publish_agent_to_dns` (default: true)
  - Added `update_index` parameter to `delete_agent_from_dns` (default: true)

- **New Core Module** (`src/dns_aid/core/indexer.py`)
  - `read_index()` - Read `_index._agents.*` TXT record
  - `update_index()` - Add/remove agents from index (read-modify-write)
  - `delete_index()` - Remove entire index record
  - `sync_index()` - Scan DNS and rebuild index from actual records
  - `IndexEntry` dataclass for agent entries
  - `IndexResult` dataclass for operation results

### Changed
- `publish` command now auto-creates/updates the domain's agent index by default
- `delete` command now auto-removes the agent from the domain's index by default
- MockBackend now returns `values` at top level (consistent with Route53 backend)
- Test suite expanded to 607 unit tests (34 new indexer tests)

### Fixed
- MockBackend `list_records` now uses substring matching (consistent with Route53)

## [0.2.1] - 2026-01-15

### Added
- **Cloudflare DNS Backend**
  - New `CloudflareBackend` for Cloudflare DNS API v4
  - Free tier support - ideal for demos and workshops
  - Full DNS-AID compliance with ServiceMode SVCB records
  - Zone auto-discovery from domain name
  - 32 unit tests with mocked API responses

### Changed
- CLI `--backend` option now accepts "cloudflare"
- Updated getting-started.md with Cloudflare setup instructions
- README updated with Cloudflare examples

## [0.2.0] - 2026-01-13

### Added
- **DNS-AID Compliance**
  - Added `mandatory="alpn,port"` parameter to SVCB records per IETF draft
  - Ensures proper agent discovery signaling

- **Top-Level API Improvements**
  - Exported `unpublish()` and `delete()` (alias) to top-level API
  - Simpler imports: `from dns_aid import publish, unpublish, delete`

- **MCP E2E Test Script** (`scripts/test_mcp_e2e.py`)
  - Automated testing of all MCP tools via HTTP transport
  - Auto-start capability for MCP server
  - Full publish/discover/verify/list/delete cycle

- **Demo Guide** (`docs/demo-guide.md`)
  - Step-by-step demonstration guide for conferences
  - Quick Checklist for pre-demo verification
  - ngrok integration with `ngrok-skip-browser-warning` header
  - Python library E2E script example

- **Infoblox BloxOne Backend**
  - Full support for BloxOne Cloud API
  - DNS view configuration support
  - SVCB and TXT record creation/deletion
  - Zone listing and verification
  - Integration tests with real API

- **E2E Integration Tests** (`tests/integration/test_e2e.py`)
  - Full publish → discover → verify → delete workflow test
  - Multi-protocol discovery test (MCP + A2A)
  - Security scoring verification
  - Capabilities roundtrip test

- **Documentation**
  - CODE_OF_CONDUCT.md (Contributor Covenant 2.1)
  - Comprehensive Infoblox setup guide
  - Troubleshooting guide for both backends

### Changed
- Test suite expanded to 126 unit tests + 19 integration tests (from 108 in v0.1.0)

### Planned
- Cloudflare DNS backend
- Infoblox NIOS backend (on-prem)
- Agent capability negotiation
- Multi-region discovery

## [0.1.0] - 2026-01-13

### Added
- **Core Protocol Implementation**
  - SVCB record support per RFC 9460
  - TXT record metadata for capabilities and versioning
  - DNS-AID naming convention: `_{agent}._{protocol}._agents.{domain}`
  - Support for MCP (Model Context Protocol) and A2A (Agent-to-Agent) protocols

- **Python Library**
  - `publish()` - Publish agents to DNS
  - `discover()` - Discover agents at a domain
  - `verify()` - Verify DNS-AID records with security scoring
  - Pydantic models with full validation
  - Async/await throughout

- **CLI Interface** (`dns-aid`)
  - `dns-aid publish` - Publish agent records
  - `dns-aid discover` - Find agents at a domain
  - `dns-aid verify` - Check DNS record validity
  - `dns-aid list` - List all agents in a zone
  - `dns-aid delete` - Remove agent records
  - `dns-aid zones` - List available DNS zones
  - Rich terminal output with tables and colors

- **MCP Server** (`dns-aid-mcp`)
  - 5 MCP tools for AI agent integration
  - Stdio transport for Claude Desktop
  - HTTP transport with health endpoints
  - `/health`, `/ready`, `/` endpoints for orchestration

- **DNS Backends**
  - AWS Route 53 backend (production-ready)
  - Mock backend for testing

- **Security Features**
  - Comprehensive input validation (RFC 1035 compliant)
  - DNSSEC validation support
  - DANE/TLSA advisory checking
  - Security scoring (0-100) for agents
  - Default localhost binding for HTTP transport

- **Developer Experience**
  - Type hints throughout
  - Structured logging with structlog
  - Comprehensive test suite (108 tests)
  - GitHub Actions CI/CD pipeline
  - Docker support with multi-stage builds

### Security
- All inputs validated against DNS naming standards
- No hardcoded credentials
- Bandit security scanning in CI
- Dependency vulnerability checking with pip-audit

### Documentation
- Comprehensive README with examples
- Getting Started guide with AWS setup
- Security policy and vulnerability reporting
- Contributing guidelines

## References

- [IETF draft-mozleywilliams-dnsop-dnsaid-02](https://datatracker.ietf.org/doc/draft-mozleywilliams-dnsop-dnsaid/)
- [RFC 9460 - SVCB and HTTPS Resource Records](https://www.rfc-editor.org/rfc/rfc9460.html)
- [RFC 4033-4035 - DNSSEC](https://www.rfc-editor.org/rfc/rfc4033.html)

[Unreleased]: https://github.com/dns-aid/dns-aid-core/compare/v0.28.1...HEAD
[0.28.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.28.0...v0.28.1
[0.28.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.27.0...v0.28.0
[0.24.4]: https://github.com/dns-aid/dns-aid-core/compare/v0.24.3...v0.24.4
[0.24.3]: https://github.com/dns-aid/dns-aid-core/compare/v0.24.2...v0.24.3
[0.24.2]: https://github.com/dns-aid/dns-aid-core/compare/v0.24.1...v0.24.2
[0.24.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.24.0...v0.24.1
[0.24.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.21.3...v0.23.0
[0.21.3]: https://github.com/dns-aid/dns-aid-core/compare/v0.21.2...v0.21.3
[0.21.2]: https://github.com/dns-aid/dns-aid-core/compare/v0.21.1...v0.21.2
[0.21.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.18.6...v0.19.0
[0.18.6]: https://github.com/dns-aid/dns-aid-core/compare/v0.18.5...v0.18.6
[0.18.5]: https://github.com/dns-aid/dns-aid-core/compare/v0.18.4...v0.18.5
[0.18.4]: https://github.com/dns-aid/dns-aid-core/compare/v0.18.3...v0.18.4
[0.18.3]: https://github.com/dns-aid/dns-aid-core/compare/v0.18.2...v0.18.3
[0.18.2]: https://github.com/dns-aid/dns-aid-core/compare/v0.18.1...v0.18.2
[0.18.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.17.3...v0.18.0
[0.17.3]: https://github.com/dns-aid/dns-aid-core/compare/v0.17.2...v0.17.3
[0.17.2]: https://github.com/dns-aid/dns-aid-core/compare/v0.17.1...v0.17.2
[0.17.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.14.5...v0.15.0
[0.14.5]: https://github.com/dns-aid/dns-aid-core/compare/v0.14.4...v0.14.5
[0.14.4]: https://github.com/dns-aid/dns-aid-core/compare/v0.14.3...v0.14.4
[0.14.3]: https://github.com/dns-aid/dns-aid-core/compare/v0.14.2...v0.14.3
[0.14.2]: https://github.com/dns-aid/dns-aid-core/compare/v0.14.1...v0.14.2
[0.14.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.13.6...v0.14.0
[0.13.6]: https://github.com/dns-aid/dns-aid-core/compare/v0.13.5...v0.13.6
[0.13.5]: https://github.com/dns-aid/dns-aid-core/compare/v0.13.4...v0.13.5
[0.13.4]: https://github.com/dns-aid/dns-aid-core/compare/v0.13.3...v0.13.4
[0.13.3]: https://github.com/dns-aid/dns-aid-core/compare/v0.13.2...v0.13.3
[0.13.2]: https://github.com/dns-aid/dns-aid-core/compare/v0.13.1...v0.13.2
[0.13.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.12.1...v0.13.0
[0.12.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.7.3...v0.8.0
[0.7.3]: https://github.com/dns-aid/dns-aid-core/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/dns-aid/dns-aid-core/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.6.9...v0.7.0
[0.6.9]: https://github.com/dns-aid/dns-aid-core/compare/v0.6.8...v0.6.9
[0.6.8]: https://github.com/dns-aid/dns-aid-core/compare/v0.6.7...v0.6.8
[0.6.7]: https://github.com/dns-aid/dns-aid-core/compare/v0.6.6...v0.6.7
[0.6.6]: https://github.com/dns-aid/dns-aid-core/compare/v0.6.5...v0.6.6
[0.6.5]: https://github.com/dns-aid/dns-aid-core/compare/v0.6.4...v0.6.5
[0.6.4]: https://github.com/dns-aid/dns-aid-core/compare/v0.6.3...v0.6.4
[0.6.3]: https://github.com/dns-aid/dns-aid-core/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/dns-aid/dns-aid-core/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.4.9...v0.5.0
[0.4.9]: https://github.com/dns-aid/dns-aid-core/compare/v0.4.8...v0.4.9
[0.4.8]: https://github.com/dns-aid/dns-aid-core/compare/v0.3.1...v0.4.8
[0.3.1]: https://github.com/dns-aid/dns-aid-core/releases/tag/v0.3.1
[0.3.0]: https://github.com/dns-aid/dns-aid-core/releases/tag/v0.3.1
[0.2.1]: https://github.com/dns-aid/dns-aid-core/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/dns-aid/dns-aid-core/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/dns-aid/dns-aid-core/releases/tag/v0.1.0
