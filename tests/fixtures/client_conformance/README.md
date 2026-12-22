# DNS-AID client conformance vectors

Language-neutral test vectors for the client section of
[#364](https://github.com/dns-aid/dns-aid-core/issues/364) (proposed in #276).

| File | Question | Issues |
|---|---|---|
| `s1-dns-failure.json` | Is a failed lookup told apart from "no record"? | #359 |
| `s2-target-substitution.json` | Is TLS authenticated for the agent's name, not the TargetName? | #361 |
| `s3-unknown-protocol.json` | Does an unknown protocol never match a known one? | #319, #335, #348 |
| `s4-companion-txt.json` | Is TXT ignored without a service record? | #365, #359 |
| `s5-wildcard.json` | Are names never guessed, and a record never taken as proof? | #360, #335 |
| `s6-malformed-well-known.json` | Is a malformed `well-known` rejected, not read as absent? | #322 |

A vector states the requirement. What a client fails today is recorded in its adapter, never here.

## Running the Python adapter

```bash
uv run pytest tests/unit/conformance            # known failures are strict xfails
uv run pytest tests/unit/conformance --runxfail # known failures shown as failures
```

It runs `discover()` and `AgentClient.invoke()` over real DNS packets and TLS handshakes on loopback.
A known failure needs an entry in `_known_failures.py` (issue, failing checks) and
`known_failures.json` (everything the client did). Any deviation is an error that prints the new
record, so a second bug cannot hide behind the first.

## Writing an adapter

1. Serve `dns.records` with RFC 4592 wildcards. `dns.outcomes` come first.
2. Start an HTTPS server per entry in `hosts` and route its address there. Addresses under
   `unreachable` refuse connections. Traffic to anything else must fail the run.
3. Configure the client from `trust`, run `operation`, and check all of `expect`.

`schema.json` defines the syntax. The less obvious inputs:

| Field | Meaning |
|---|---|
| `type: "BINDING"` | SVCB or HTTPS: run once per entry in `bindings` (default SVCB). |
| `answer_orders: "all"` | Run once per order of the `BINDING` records. |
| `agent_protocol` | The protocol, in the carrier the client reads: `alpn` today, `proto` later. |
| `params` | SvcParams by name. `{"hex": ...}` is a raw value. |
| `requires_keys` | Keys without an agreed number. Skip until the client has one. |
| `certificates` | The first is the default; another is served when the SNI is one of its names. |
| `disputed` | A source that says otherwise, and why the vector does not follow it. |

### `decision`

| Value | The client must |
|---|---|
| `found` / `absent` | return agents / none, as an ordinary result |
| `failed` | report the failure explicitly; fewer agents, or none, is not a report |
| `dropped` | return no agents; how it reports that is open |
| `accepted` | complete the call |
| `rejected` | return no agent, or fail every call to one |
| `unspecified` | satisfy the other checks |

### `reached`

Every vector names what shows that the client got to the boundary under test. Without it, a client
that does nothing would pass most negative vectors.

- `queries`: each must be seen. Without a `type`, any type counts.
- `connection`, `handshake`: a TCP connection or a ClientHello at that address. If an agent was
  called, the call itself has to get there, not only discovery.
- `or_refused`: an explicit security refusal stands in for the connection or handshake, so failing
  closed early is valid. A timeout, a connection error or a silently missing agent is not a refusal.
  The flag is only set where the record itself gives a reason to refuse. A bad certificate on the
  agent's own host can only be found by a handshake.

### Other checks

- `agents` is the exact set; `forbidden_agents` must not appear. `verified` means that a DNSSEC,
  signature or DANE check vouches for the agent.
- `fallback.queries` are `forbidden`, `required` or `permitted`. `allowed_query_names` is every name
  the client may query.
- `http.requests` must arrive: exactly `count` times, or at least once without it. `exclusive` allows
  no others, `connections_allowed: false` no connection at all.
- `origin` must be the SNI of every ClientHello and the `Host` of every request. No request may use a
  session whose certificate is not trusted and valid for it.

## Limits

- **DNSSEC is simulated.** The bench plays a validating resolver: it sets the AD bit, or answers
  SERVFAIL with an Extended DNS Error. This shows that the client acts on its resolver's report. It
  shows nothing about chain validation, which this client does not do.
- **HTTP/2 is not covered.** The bench only offers HTTP/1.1, which is all this client uses. An HTTP/2
  client needs the `origin` check on `:authority`.
- **MCP calls are not covered.** TLS identity is checked for A2A calls and descriptor fetches.
- **Isolation** covers Python's `socket` module, not extension modules with their own sockets.

## Draft compatibility

- SVCB or HTTPS is undecided (#358), so `BINDING` favours neither.
- `proto` has no SvcParamKey number yet. The `s3-proto-*` vectors start once it is in
  `DNS_AID_KEY_MAP`.
- `profile: "legacy"` marks transition behaviour that can be retired later.

**Disputed, for the maintainers to decide.** The vectors hold the published standard until then:

| Question | Vector follows | Other position |
|---|---|---|
| Malformed record beside a valid one (`s6-malformed-rrset`) | RFC 9460 section 2.2: MUST reject the entire RRset | #322: drop the malformed record |
| Origin of a descriptor (`s2-*-descriptor`) | RFC 9460 section 2.3, #361: the original name | draft-mk-dnsop-svcb-well-known-01 section 4: the TargetName, unless the mapping document says otherwise |

**Open, and not tested:**

- An absent `well-known`: draft-blwm-dawn-common-discovery-parameters-00 section 3.2.8 implies the
  protocol's default location, #360 removes default-path fetches.
- A record that names no protocol at all, such as `alpn=h2` alone.
- For SVCB records, RFC 9460 has a MUST only for certificate validation. Its SNI and `Host` rule
  (section 9.4) is written for HTTPS records; #361 asks for both.
