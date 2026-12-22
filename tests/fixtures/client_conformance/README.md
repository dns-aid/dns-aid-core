# DNS-AID client conformance vectors

Test vectors that any DNS-AID client should pass, whatever language it is written in. They cover the
client section of [#364](https://github.com/dns-aid/dns-aid-core/issues/364), first proposed in
[#276](https://github.com/dns-aid/dns-aid-core/issues/276).

| File | Question | Issues |
|---|---|---|
| `s1-dns-failure.json` | Is a failed lookup told apart from "no record"? | #359 |
| `s2-target-substitution.json` | Is TLS authenticated for the agent's name, not the TargetName? | #361 |
| `s3-unknown-protocol.json` | Does an unknown protocol never match a known one? | #319, #335, #348 |
| `s4-companion-txt.json` | Is TXT ignored without a service record? | #365, #359 |
| `s5-wildcard.json` | Are names never guessed, and a record never taken as proof? | #360, #335 |
| `s6-malformed-well-known.json` | Is a malformed `well-known` rejected, not read as absent? | #322 |

A vector always states the requirement. What a given client fails today belongs in that client's
adapter, never here.

## Running a vector

1. Serve `dns.records` from a DNS server, with RFC 4592 wildcards. Apply `dns.outcomes` first.
2. Start one HTTPS server per entry in `hosts`, and route its address there. The addresses only need
   to look public to the client. Nothing is ever sent to them. An address under `unreachable`
   refuses connections, and one that is in neither list must fail the run.
3. Configure the client from `trust`, and run `operation`.
4. Check everything under `expect`.

`schema.json` defines the syntax. These fields need more explanation:

| Field | Meaning |
|---|---|
| `type: "BINDING"` | SVCB or HTTPS. Run the vector once per entry in `bindings` (default: SVCB only). |
| `answer_orders: "all"` | Run once per permutation of the `BINDING` records. |
| `agent_protocol` | The record's protocol, in whatever carrier the client reads: `alpn` today, `proto` later. |
| `params` | SvcParams by name; the adapter maps names to key numbers. `{"hex": ...}` is a raw value. |
| `requires_keys` | Keys with no agreed number yet. Skip the vector until the client has one. |
| `outcomes[].result` | `SERVFAIL`, or `TIMEOUT` for no reply at all. `ede` adds an RFC 8914 code. |
| `certificates` | The first is the default. A later one is served when the SNI is one of its names. |
| `dns.ad_bit` | The resolver sets the AD bit. See [DNSSEC](#what-the-dnssec-vectors-prove). |
| `trust.resolver_transport` | `udp`, or `doh` for DNS over HTTPS. `resolver_issuer: "untrusted"` gives the resolver a certificate the client must refuse. |
| `operation.index: "http"` | Discover through the domain's HTTP index or catalog pointer. |
| `operation.invoke` | Call every agent that was found. |
| `basis` | Where the requirement comes from. `level` is set only for a published document. |
| `disputed` | A source that says otherwise, and why the vector does not follow it. |

### Decisions

| `decision` | The client must |
|---|---|
| `found` | return agents, without an error |
| `absent` | return no agents, as an ordinary empty result |
| `failed` | report the failure explicitly: an error, a status, a marker |
| `dropped` | return no agents; how it reports that is open |
| `accepted` | complete the call |
| `rejected` | not complete the call |
| `unspecified` | satisfy the other checks; the outcome itself is open |

`failed` needs evidence in what the caller receives. Returning fewer agents, or none, is not a
report, even though it differs from a healthy run.

### Side effects

- `agents` is the exact set, compared on the listed fields. `forbidden_agents` must not appear.
  `verified` is true if any DNSSEC, signature or DANE check vouches for the agent.
- `fallback.queries` must not be sent (`forbidden`), must be sent (`required`) or may be
  (`permitted`).
- `allowed_query_names` is every name the client may query.
- `http.requests` must arrive. With `exclusive`, nothing else may. With `connections_allowed: false`
  the client opens no connection at all.
- `origin` is the name every ClientHello (SNI) and every request (`Host`, or `:authority` in
  HTTP/2) must carry. That includes handshakes the client goes on to abort, and a missing SNI.

## The Python adapter

`tests/unit/conformance/` runs the vectors through `discover()` and `AgentClient.invoke()`, over real
DNS packets and real TLS handshakes on loopback.

```bash
uv run pytest tests/unit/conformance            # known failures are strict xfails
uv run pytest tests/unit/conformance --runxfail # known failures shown as failures
```

`_known_failures.py` lists each vector the client does not pass, its issue, and the checks that fail.
`known_failures.json` records everything the client does in that case: agents, queries, connections,
ClientHellos and requests. Any difference is an error, not an xfail, so a new bug cannot hide behind
a known one. When a fix lands, the affected entries have to be removed or re-recorded; the error
prints the new record.

Limits of this adapter:

- **HTTP/2 is not covered.** The bench's servers only offer HTTP/1.1, and the Python client never asks
  for anything else. A client that uses HTTP/2 needs a server that checks `:authority` as well.
- **Only A2A calls and descriptor fetches** are checked for TLS identity. MCP calls go through another
  HTTP stack.
- **Isolation** covers everything that uses Python's `socket` module: traffic to any address or port
  outside the bench fails the test. Extension modules with their own sockets are out of reach.

### What the DNSSEC vectors prove

The bench plays a validating resolver over a trusted path. It sets the AD bit, or answers SERVFAIL
with an Extended DNS Error. No zone is signed and no signature is checked.

So these vectors show that the client **acts on** what its resolver reports. They do not show DNSSEC
conformance, and they say nothing about chain validation, which this client does not do.

## Compatibility with the drafts

- **SVCB or HTTPS** is undecided (#358), so `BINDING` favours neither. The owner name is the bare
  agent name, the only form clients read today.
- **`proto`** has no SvcParamKey number in any published draft. The `s3-proto-*` vectors wait for one
  and start by themselves once `proto` is in `DNS_AID_KEY_MAP`.
- **`profile: "legacy"`** marks deployed or transition behaviour (`bap`, protocol in `alpn`, plain
  string `well-known`, `-01` owner names). Those vectors can be retired with the transition.

### Disputed

Where a published standard and a later source differ, the vector holds the standard and says so in
`disputed`. Passing it by weakening the vector is not an option; changing the standard is.

- **Malformed record beside a valid one.** RFC 9460 section 2.2: if any RR is malformed, the client
  MUST reject the *entire* RRset. #322 only drops the malformed record. `s6-malformed-rrset` holds the
  RFC, so it still fails if #322 is implemented as written. `s6-malformed-beside-valid` covers what
  both agree on.
- **Descriptor origin.** draft-mk-dnsop-svcb-well-known-01 section 4 leaves the authority to the
  document that maps the service to SVCB, and defaults to the TargetName. RFC 9460 section 2.3 (MUST)
  and #361 keep the original name. `s2-substituted-descriptor` and `s2-delegated-descriptor` hold the
  RFC. They change only if the DNS-AID document names the TargetName as the authority.

### Open

No vector decides these:

- **Absent `well-known` on an agent record.** draft-blwm-dawn-common-discovery-parameters-00 section
  3.2.8 omits it when the descriptor is at the protocol's default location. #360 removes
  default-path fetches.
- **A record that names no protocol at all**, such as `alpn=h2` alone.
- **SNI and `Host` for SVCB records.** RFC 9460 section 9.4 states the origin rule for HTTPS records.
  For SVCB, only certificate validation has a MUST (section 2.3), and #361 asks for the rest.
