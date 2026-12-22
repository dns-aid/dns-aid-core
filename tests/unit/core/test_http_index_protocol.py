# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""HTTP index protocol selection with real DNS parsing and no network (#277)."""

import dns.asyncresolver
import dns.exception
import dns.message
import dns.rdatatype
import dns.resolver
import dns.rrset
import httpx
import pytest

from dns_aid import discover
from dns_aid.core.discoverer import DNSSECError

ENDPOINT = "https://example.com/openapi.json"
CAPABILITIES = ["clinic-info", "services", "promotions", "prices", "callback-request"]


@pytest.fixture
def index_network(monkeypatch):
    """Mock only DNS/HTTP I/O; keep index, SVCB and discovery logic real."""
    entry = {
        "location": {"fqdn": "public-api.example.com", "endpoint": ENDPOINT},
        "capability": {"protocols": ["https"], "capabilities": CAPABILITIES},
    }
    state = {
        "entries": {"public-api": entry},
        "entry": entry,
        "rrtype": "HTTPS",
        "params": "",
        "dns_present": True,
        "dns_queries": [],
        "http_requests": [],
    }
    monkeypatch.delenv("DNS_AID_LEGACY_01_FALLBACK", raising=False)

    async def resolve(_self, qname, rdtype="A", *args, **kwargs):
        name = str(qname).rstrip(".").lower()
        kind = rdtype.upper() if isinstance(rdtype, str) else dns.rdatatype.to_text(rdtype)
        state["dns_queries"].append((name, kind))
        if (name, kind) in state.get("rrsets", {}):
            texts = state["rrsets"][(name, kind)]
        elif name == "_index._agents.example.com" and kind == "TXT":
            texts = ['"agents=public-api:https"']
        elif state["dns_present"] and name == "public-api.example.com" and kind == state["rrtype"]:
            responses = state.get("service_responses")
            if responses is None:
                texts = ["1 example.com. " + state["params"]]
            else:
                attempt = state["dns_queries"].count((name, kind)) - 1
                texts = responses[min(attempt, len(responses) - 1)]
                if isinstance(texts, Exception):
                    raise texts
        else:
            raise dns.resolver.NoAnswer()
        query = dns.message.make_query(name + ".", kind)
        response = dns.message.make_response(query)
        response.answer.append(dns.rrset.from_text(name + ".", 300, "IN", kind, *texts))
        response = dns.message.from_wire(response.to_wire(want_shuffle=False))
        return dns.resolver.Answer(
            query.question[0].name, dns.rdatatype.from_text(kind), 1, response
        )

    def respond(request):
        state["http_requests"].append(str(request.url))
        if str(request.url) == "https://example.com/.well-known/agents-index.json":
            return httpx.Response(200, json=state["entries"])
        return httpx.Response(404)

    real_client = httpx.AsyncClient

    def client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(respond)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", resolve)
    monkeypatch.setattr(httpx, "AsyncClient", client)
    return state


@pytest.mark.parametrize("rrtype", ["SVCB", "HTTPS"])
@pytest.mark.parametrize(
    ("protocols", "expected"),
    [
        (["https"], "https"),
        (["mcp"], "mcp"),
        (["a2a"], "a2a"),
        (["https", "mcp"], "https"),
        (["mcp", "https"], "mcp"),
        (["HTTPS"], "https"),
        (["openapi", "https"], "https"),
        (["unknown", "https"], "https"),
        ([None, 42, "", "mcp"], "mcp"),
        ([None, "a2a"], "a2a"),
        (["", "HTTPS"], "https"),
        (["unknown", "mcp", "https"], "mcp"),
        (["unknown", "https", "mcp"], "https"),
    ],
)
async def test_first_supported_declared_protocol(index_network, rrtype, protocols, expected):
    index_network["rrtype"] = rrtype
    index_network["entry"]["capability"]["protocols"] = protocols
    result = await discover("example.com", use_http_index=True, enrich_endpoints=False)
    assert len(result.agents) == 1
    agent = result.agents[0]
    assert agent.protocol.value == expected
    assert agent.fqdn == "public-api.example.com"
    assert agent.endpoint_url == ENDPOINT
    assert agent.capabilities == CAPABILITIES
    assert agent.endpoint_source == "dns_svcb_enriched"
    assert agent.capability_source == "http_index"
    assert ("public-api.example.com", rrtype) in index_network["dns_queries"]


@pytest.mark.parametrize("rrtype", ["SVCB", "HTTPS"])
@pytest.mark.parametrize("caller", [None, "mcp"])
async def test_unknown_primary_uses_next_supported_protocol(index_network, rrtype, caller):
    index_network["rrtype"] = rrtype
    index_network["entry"]["capability"]["protocols"] = ["openapi", "mcp"]
    result = await discover(
        "example.com", protocol=caller, use_http_index=True, enrich_endpoints=False
    )
    assert ("public-api.example.com", rrtype) in index_network["dns_queries"], (
        result.agents,
        index_network["dns_queries"],
    )
    assert [agent.protocol.value for agent in result.agents] == ["mcp"]
    assert result.agents[0].endpoint_source == "dns_svcb_enriched"


@pytest.mark.parametrize("caller", ["https", "mcp", "a2a"])
async def test_caller_filter_against_https_only(index_network, caller):
    result = await discover(
        "example.com", protocol=caller, use_http_index=True, enrich_endpoints=False
    )
    assert [a.protocol.value for a in result.agents] == (["https"] if caller == "https" else [])
    if result.agents:
        assert result.agents[0].endpoint_url == ENDPOINT
        assert result.agents[0].capabilities == CAPABILITIES
    else:
        # DNS is asked even though the index doesn't declare the filter: the
        # record, not the index, is authoritative for the protocol.
        assert any(qname == "public-api.example.com" for qname, _ in index_network["dns_queries"])


@pytest.mark.parametrize(
    "protocols",
    [["https", "mcp"], ["mcp", "https"], ["openapi", "mcp"], ["unknown", "https"]],
)
@pytest.mark.parametrize("caller", ["https", "mcp", "a2a"])
@pytest.mark.parametrize("dns_present", [True, False])
async def test_filter_selects_declared_member(index_network, protocols, caller, dns_present):
    index_network["entry"]["capability"]["protocols"] = protocols
    index_network["dns_present"] = dns_present
    result = await discover(
        "example.com", protocol=caller, use_http_index=True, enrich_endpoints=False
    )
    assert [a.protocol.value for a in result.agents] == ([caller] if caller in protocols else [])
    if caller not in protocols and dns_present:
        assert any(qname == "public-api.example.com" for qname, _ in index_network["dns_queries"])


@pytest.mark.parametrize("missing", [True, False])
@pytest.mark.parametrize("caller", [None, "https"])
async def test_undeclared_protocol_keeps_existing_fallback(index_network, missing, caller):
    capability = index_network["entry"]["capability"]
    if missing:
        capability.pop("protocols")
    else:
        capability["protocols"] = []
    result = await discover(
        "example.com", protocol=caller, use_http_index=True, enrich_endpoints=False
    )
    assert [a.protocol.value for a in result.agents] == [caller or "mcp"]


@pytest.mark.parametrize("protocols", [["unknown"], [42], [None], [""], [None, 42, "", "unknown"]])
@pytest.mark.parametrize("dns_present", [True, False])
async def test_unsupported_protocols_are_not_invented(index_network, protocols, dns_present):
    index_network["entry"]["capability"]["protocols"] = protocols
    index_network["dns_present"] = dns_present
    result = await discover("example.com", use_http_index=True, enrich_endpoints=False)
    # DNS is asked, but this record names no protocol, so nothing is invented.
    assert result.agents == []
    if dns_present:
        assert any(qname == "public-api.example.com" for qname, _ in index_network["dns_queries"])


@pytest.mark.parametrize("protocols", [["https"], ["openapi", "https"]])
@pytest.mark.parametrize("params", ['alpn="mcp"', 'key65402="mcp=1.0" alpn="https"'])
@pytest.mark.parametrize("caller", [None, "https"])
async def test_dns_protocol_remains_authoritative(index_network, protocols, params, caller):
    index_network["entry"]["capability"]["protocols"] = protocols
    index_network["params"] = params
    result = await discover(
        "example.com", protocol=caller, use_http_index=True, enrich_endpoints=False
    )
    assert [a.protocol.value for a in result.agents] == (["mcp"] if caller is None else [])


async def test_txt_enumeration_and_https65_unchanged(index_network):
    result = await discover("example.com", enrich_endpoints=False)
    assert len(result.agents) == 1
    agent = result.agents[0]
    assert agent.protocol.value == "https"
    assert agent.endpoint_url == "https://example.com:443"
    assert agent.capabilities == []
    assert agent.endpoint_source == "dns_svcb"
    assert agent.capability_source == "none"
    assert index_network["http_requests"] == []


@pytest.mark.parametrize(
    ("protocols", "expected"),
    [
        (["https"], "https"),
        (["openapi", "https"], "https"),
        ([None, 42, "", "mcp", "https"], "mcp"),
        (["unknown", "a2a"], "a2a"),
    ],
)
async def test_http_only_fallback_retains_provenance(index_network, protocols, expected):
    index_network["entry"]["capability"]["protocols"] = protocols
    index_network["dns_present"] = False
    result = await discover("example.com", use_http_index=True, enrich_endpoints=False)
    assert len(result.agents) == 1
    assert result.agents[0].protocol.value == expected
    assert result.agents[0].endpoint_source == "http_index_fallback"
    assert result.agents[0].capability_source == "http_index"
    assert result.agents[0].endpoint_url == ENDPOINT
    assert result.agents[0].capabilities == CAPABILITIES
    assert index_network["dns_queries"].count(("public-api.example.com", "SVCB")) == 1
    assert index_network["dns_queries"].count(("public-api.example.com", "HTTPS")) == 1


@pytest.mark.parametrize("protocols", [["https"], ["openapi", "https", "https"]])
async def test_duplicate_candidate_deduplicated(index_network, protocols):
    index_network["entry"]["capability"]["protocols"] = protocols
    index_network["entries"]["duplicate"] = index_network["entry"]
    result = await discover("example.com", use_http_index=True, enrich_endpoints=False)
    assert len(result.agents) == 1
    assert result.agents[0].protocol.value == "https"


@pytest.mark.parametrize("fqdn", ["public-api._agents.example.com", "public-api.example.com."])
@pytest.mark.parametrize("protocols", [["https"], ["openapi", "https"]])
async def test_walkable_and_absolute_fqdn(index_network, fqdn, protocols):
    index_network["entry"]["capability"]["protocols"] = protocols
    index_network["entry"]["location"]["fqdn"] = fqdn
    result = await discover("example.com", use_http_index=True, enrich_endpoints=False)
    assert [a.protocol.value for a in result.agents] == ["https"]
    assert result.agents[0].endpoint_source == "dns_svcb_enriched"


@pytest.mark.parametrize("caller", [None, "a2a", "mcp"])
async def test_legacy_fqdn_protocol_precedes_declarations(index_network, caller):
    index_network["entry"]["location"]["fqdn"] = "_public-api._a2a._agents.example.com"
    index_network["entry"]["capability"]["protocols"] = ["openapi", "mcp"]
    result = await discover(
        "example.com", protocol=caller, use_http_index=True, enrich_endpoints=False
    )
    assert [agent.protocol.value for agent in result.agents] == ([] if caller == "mcp" else ["a2a"])
    if caller == "mcp":
        assert not any(
            qname == "public-api.example.com" for qname, _ in index_network["dns_queries"]
        )


async def test_scalar_protocol_accepted_by_existing_parser(index_network):
    index_network["entry"]["capability"]["protocols"] = "https"
    result = await discover("example.com", use_http_index=True, enrich_endpoints=False)
    assert [a.protocol.value for a in result.agents] == ["https"]


async def test_enrichment_does_not_bypass_dnssec(index_network):
    with pytest.raises(DNSSECError):
        await discover(
            "example.com", use_http_index=True, enrich_endpoints=False, require_dnssec=True
        )


async def test_enrichment_does_not_bypass_signature_filter(index_network):
    result = await discover(
        "example.com", use_http_index=True, enrich_endpoints=False, require_signed=True
    )
    assert result.agents == []


@pytest.mark.parametrize("protocols", [["https"], ["openapi", "https"]])
async def test_filter_finds_an_agent_dns_names_despite_the_index(index_network, protocols):
    """Index says https, DNS says alpn=mcp: protocol=mcp finds it, like discover() does."""
    index_network["entry"]["capability"]["protocols"] = protocols
    index_network["params"] = 'alpn="mcp"'
    filtered = await discover(
        "example.com", protocol="mcp", use_http_index=True, enrich_endpoints=False
    )
    unfiltered = await discover("example.com", use_http_index=True, enrich_endpoints=False)
    assert [a.protocol.value for a in filtered.agents] == ["mcp"]
    assert [a.protocol.value for a in unfiltered.agents] == ["mcp"]


@pytest.mark.parametrize("protocols", [["openapi"], ["rest"], [None, 42]])
@pytest.mark.parametrize("params", ['alpn="mcp"', 'key65402="a2a"'])
async def test_unsupported_declaration_found_when_dns_names_the_protocol(
    index_network, protocols, params
):
    index_network["entry"]["capability"]["protocols"] = protocols
    index_network["params"] = params
    result = await discover("example.com", use_http_index=True, enrich_endpoints=False)
    expected = "mcp" if "mcp" in params else "a2a"
    assert [a.protocol.value for a in result.agents] == [expected]


async def test_unsupported_declaration_without_dns_builds_no_http_only_record(index_network):
    index_network["entry"]["capability"]["protocols"] = ["openapi"]
    index_network["dns_present"] = False
    result = await discover("example.com", use_http_index=True, enrich_endpoints=False)
    assert result.agents == []


@pytest.mark.parametrize("rrtype", ["SVCB", "HTTPS"])
@pytest.mark.parametrize("reverse", [False, True], ids=["mcp-first", "a2a-first"])
@pytest.mark.parametrize("priorities", [(1, 2), (2, 1), (1, 1)])
@pytest.mark.parametrize("signal", ["alpn", "bap"])
@pytest.mark.parametrize(
    ("protocols", "caller", "expected"),
    [
        (["https"], "a2a", "a2a"),
        (["mcp"], "a2a", "a2a"),
        (["openapi"], None, "mcp"),
        (["openapi"], "a2a", "a2a"),
        (["a2a"], None, "a2a"),
    ],
    ids=["https-filter-a2a", "mcp-filter-a2a", "openapi", "openapi-filter-a2a", "a2a"],
)
async def test_review_multiprotocol_owner(
    index_network, rrtype, reverse, priorities, signal, protocols, caller, expected
):
    """The five review cases must select one matching DNS record in one probe."""
    index_network["rrtype"] = rrtype
    index_network["entry"]["capability"]["protocols"] = protocols
    index_network["entry"]["location"].pop("endpoint")
    # BAP takes precedence even over a conflicting recognized ALPN token.
    mcp = 'alpn="mcp"' if signal == "alpn" else 'key65402="mcp=1.0" alpn="a2a"'
    a2a = 'alpn="a2a"' if signal == "alpn" else 'key65402="a2a=1.0" alpn="mcp"'
    records = [
        f"{priorities[0]} mcp.example.com. {mcp} port=8443",
        f"{priorities[1]} a2a.example.com. {a2a} port=9443",
    ]
    index_network["service_responses"] = [records[::-1] if reverse else records]

    result = await discover(
        "example.com", protocol=caller, use_http_index=True, enrich_endpoints=False
    )

    assert [agent.protocol.value for agent in result.agents] == [expected], index_network[
        "dns_queries"
    ]
    agent = result.agents[0]
    port = 8443 if expected == "mcp" else 9443
    assert agent.target_host == f"{expected}.example.com"
    assert agent.port == port
    assert agent.endpoint_url == f"https://{expected}.example.com:{port}"
    assert agent.endpoint_source == "dns_svcb"
    assert agent.capabilities == CAPABILITIES
    assert agent.capability_source == "http_index"
    assert index_network["dns_queries"].count(("public-api.example.com", "SVCB")) == 1
    assert index_network["dns_queries"].count(("public-api.example.com", "HTTPS")) == (
        rrtype == "HTTPS"
    )


@pytest.mark.parametrize("rrtype", ["SVCB", "HTTPS"])
@pytest.mark.parametrize("later", ["other-protocol", "no-signal", "timeout"])
async def test_explicit_dns_protocol_needs_no_recheck(index_network, rrtype, later):
    """Keep the first record's protocol and endpoint even if a recheck would differ."""
    index_network["rrtype"] = rrtype
    index_network["entry"]["capability"]["protocols"] = ["openapi"]
    index_network["entry"]["location"].pop("endpoint")
    second = {
        "other-protocol": ['1 a2a.example.com. alpn="a2a" port=9443'],
        "no-signal": ["1 unrelated.example.com. port=9443"],
        "timeout": dns.exception.Timeout(),
    }[later]
    index_network["service_responses"] = [
        ['1 mcp.example.com. alpn="mcp" port=8443'],
        second,
    ]

    result = await discover("example.com", use_http_index=True, enrich_endpoints=False)

    assert [agent.protocol.value for agent in result.agents] == ["mcp"], index_network[
        "dns_queries"
    ]
    agent = result.agents[0]
    assert agent.target_host == "mcp.example.com"
    assert agent.endpoint_url == "https://mcp.example.com:8443"
    assert agent.endpoint_source == "dns_svcb"
    assert index_network["dns_queries"].count(("public-api.example.com", "SVCB")) == 1
    assert index_network["dns_queries"].count(("public-api.example.com", "HTTPS")) == (
        rrtype == "HTTPS"
    )


@pytest.mark.parametrize("rrtype", ["SVCB", "HTTPS"])
async def test_other_record_cannot_supply_missing_protocol_signal(index_network, rrtype):
    """A later MCP record cannot validate the first record's invented protocol."""
    index_network["rrtype"] = rrtype
    index_network["entry"]["capability"]["protocols"] = ["openapi"]
    index_network["entry"]["location"].pop("endpoint")
    index_network["service_responses"] = [
        ["1 unnamed.example.com. port=9443"],
        ['1 mcp.example.com. alpn="mcp" port=8443'],
    ]

    result = await discover("example.com", use_http_index=True, enrich_endpoints=False)

    assert result.agents == [], index_network["dns_queries"]
    assert index_network["dns_queries"].count(("public-api.example.com", "SVCB")) == 1
    assert index_network["dns_queries"].count(("public-api.example.com", "HTTPS")) == (
        rrtype == "HTTPS"
    )


@pytest.mark.parametrize("rrtype", ["SVCB", "HTTPS"])
@pytest.mark.parametrize("caller", ["https", "mcp", "a2a"])
@pytest.mark.parametrize("declared", [True, False])
async def test_strict_dns_mismatch_is_not_http_only_fallback(
    index_network, rrtype, caller, declared
):
    index_network["rrtype"] = rrtype
    index_network["entry"]["capability"]["protocols"] = [caller] if declared else ["openapi"]
    other = "mcp" if caller != "mcp" else "a2a"
    index_network["params"] = f'alpn="{other}"'

    result = await discover(
        "example.com", protocol=caller, use_http_index=True, enrich_endpoints=False
    )

    assert result.agents == []
    assert index_network["dns_queries"].count(("public-api.example.com", "SVCB")) == 1
    assert index_network["dns_queries"].count(("public-api.example.com", "HTTPS")) == (
        rrtype == "HTTPS"
    )


@pytest.mark.parametrize("rrtype", ["SVCB", "HTTPS"])
@pytest.mark.parametrize("reverse", [False, True])
async def test_filtered_owner_uses_lowest_priority_of_matching_protocol(
    index_network, rrtype, reverse
):
    index_network["rrtype"] = rrtype
    index_network["entry"]["capability"]["protocols"] = ["https"]
    index_network["entry"]["location"].pop("endpoint")
    records = [
        '9 slow.example.com. alpn="mcp" port=9443',
        '2 fast.example.com. alpn="mcp" port=8443',
        '1 a2a.example.com. alpn="a2a" port=443',
    ]
    index_network["service_responses"] = [records[::-1] if reverse else records]

    result = await discover(
        "example.com", protocol="mcp", use_http_index=True, enrich_endpoints=False
    )

    assert [a.protocol.value for a in result.agents] == ["mcp"]
    assert result.agents[0].endpoint_url == "https://fast.example.com:8443"
    assert index_network["dns_queries"].count(("public-api.example.com", "SVCB")) == 1
    assert index_network["dns_queries"].count(("public-api.example.com", "HTTPS")) == (
        rrtype == "HTTPS"
    )


@pytest.mark.parametrize("rrtype", ["SVCB", "HTTPS"])
@pytest.mark.parametrize(
    ("protocols", "caller", "params", "expected"),
    [
        (["https"], "a2a", 'alpn="a2a"', ["a2a"]),
        (["openapi"], None, 'key65402="mcp=1.0" alpn="h2"', ["mcp"]),
        (["openapi"], None, "", []),
        (["https"], "https", 'alpn="mcp"', []),
    ],
)
async def test_alias_uses_selected_target_protocol_evidence(
    index_network, rrtype, protocols, caller, params, expected
):
    index_network["entry"]["capability"]["protocols"] = protocols
    index_network["entry"]["location"].pop("endpoint")
    index_network["dns_present"] = False
    index_network["rrsets"] = {
        ("public-api.example.com", rrtype): ["0 delegate.example.com."],
        ("delegate.example.com", "SVCB"): [f"1 resolved.example.com. port=8443 {params}"],
    }

    result = await discover(
        "example.com", protocol=caller, use_http_index=True, enrich_endpoints=False
    )

    assert [a.protocol.value for a in result.agents] == expected
    if result.agents:
        assert result.agents[0].endpoint_url == "https://resolved.example.com:8443"
        assert result.agents[0].endpoint_source == "dns_svcb"
    assert index_network["dns_queries"].count(("delegate.example.com", "SVCB")) == 1
    assert index_network["dns_queries"].count(("public-api.example.com", "SVCB")) == 1
    assert index_network["dns_queries"].count(("public-api.example.com", "HTTPS")) == (
        rrtype == "HTTPS"
    )


@pytest.mark.parametrize("rrtype", ["SVCB", "HTTPS"])
@pytest.mark.parametrize(
    "fqdn",
    [
        "public-api.example.com",
        "public-api._agents.example.com",
        "_public-api._a2a._agents.example.com",
    ],
)
@pytest.mark.parametrize("params", ['alpn="a2a"', 'key65402="a2a=1.0" alpn="h2"'])
async def test_filtered_legacy_lookup_keeps_dns_evidence(
    index_network, monkeypatch, rrtype, fqdn, params
):
    monkeypatch.setenv("DNS_AID_LEGACY_01_FALLBACK", "1")
    index_network["entry"]["location"]["fqdn"] = fqdn
    index_network["entry"]["location"].pop("endpoint")
    index_network["entry"]["capability"]["protocols"] = ["https"]
    index_network["dns_present"] = False
    legacy = "_public-api._a2a._agents.example.com"
    index_network["rrsets"] = {(legacy, rrtype): [f"1 a2a.example.com. {params}"]}

    result = await discover(
        "example.com", protocol="a2a", use_http_index=True, enrich_endpoints=False
    )

    assert [a.protocol.value for a in result.agents] == ["a2a"]
    assert result.agents[0].legacy_resolved is True
    assert result.agents[0].endpoint_url == "https://a2a.example.com:443"
    assert index_network["dns_queries"].count((legacy, "SVCB")) == 1
    assert index_network["dns_queries"].count((legacy, "HTTPS")) == (rrtype == "HTTPS")
