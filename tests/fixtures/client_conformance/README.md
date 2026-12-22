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
   to look public to the client. Nothing is ever sent to them.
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
| `operation.index: "http"` | Discover through the domain's HTTP index or catalog pointer. |
| `operation.invoke` | Call every agent that was found. |
| `basis` | Where the requirement comes from. `level` is set only for a published document. |

### Decisions

| `decision` | The client must |
|---|---|
| `found` | return agents, without an error |
| `absent` | return no agents, as an ordinary empty result |
| `failed` | report something a caller can tell apart from `absent`: an error, a status, a marker |
| `dropped` | return no agents; how it reports that is open |
| `accepted` | complete the call |
| `rejected` | not complete the call |
| `unspecified` | satisfy the other checks; the outcome itself is open |

### Side effects

- `agents` is the exact set, compared on the listed fields. `forbidden_agents` must not appear.
  `verified` is true if any DNSSEC, signature or DANE check vouches for the agent.
- `fallback.queries` must not be sent (`forbidden`), must be sent (`required`) or may be
  (`permitted`).
- `allowed_query_names` is every name the client may query.
- `http.requests` must arrive. With `exclusive`, nothing else may. With `connections_allowed: false`
  the client opens no connection at all.
- `tls_name` is the SNI of every session that carried a request.

## The Python adapter

`tests/unit/conformance/` runs the vectors through `discover()` and `AgentClient.invoke()`, over real
DNS packets and real TLS handshakes on loopback.

```bash
uv run pytest tests/unit/conformance            # known failures are strict xfails
uv run pytest tests/unit/conformance --runxfail # known failures shown as failures
```

`_known_failures.py` lists each vector the client does not pass, its issue, and the exact checks that
fail. When a fix lands, the affected vectors turn red until their entries are removed.

DNS over HTTPS vectors are skipped unless `dnspython[doh]` is installed.

## Compatibility with the drafts

- **SVCB or HTTPS** is undecided (#358), so `BINDING` favours neither. The owner name is the bare
  agent name, the only form clients read today.
- **`proto`** has no SvcParamKey number in any published draft. The `s3-proto-*` vectors wait for one
  and start by themselves once `proto` is in `DNS_AID_KEY_MAP`.
- **`profile: "legacy"`** marks deployed or transition behaviour (`bap`, protocol in `alpn`, plain
  string `well-known`, `-01` owner names). Those vectors can be retired with the transition.

Open points the vectors do not decide:

- **Malformed record beside a valid one.** RFC 9460 section 2.2 rejects the whole RRset, #322 only
  the record.
- **Descriptor host.** draft-mk-dnsop-svcb-well-known-01 section 4 defaults to the TargetName, while
  RFC 9460 section 2.3 and #361 authenticate the original name. `s2-substituted-descriptor` follows
  the latter.
- **Absent `well-known` on an agent record.** draft-blwm-dawn-common-discovery-parameters-00 section
  3.2.8 omits it when the descriptor is at the protocol's default location. #360 removes
  default-path fetches.
- **A record that names no protocol at all**, such as `alpn=h2` alone.
