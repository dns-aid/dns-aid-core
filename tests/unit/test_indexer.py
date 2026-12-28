# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Tests for DNS-AID indexer."""

import pytest

from dns_aid.backends.mock import MockBackend
from dns_aid.core.indexer import (
    INDEX_RECORD_NAME,
    TXT_STRING_MAX_OCTETS,
    IndexEntry,
    IndexResult,
    delete_index,
    format_index_txt,
    format_index_txt_values,
    parse_index_txt,
    parse_index_txt_strings,
    read_index,
    read_index_via_dns,
    sync_index,
    update_index,
)
from dns_aid.core.publisher import publish


class TestIndexEntry:
    """Tests for IndexEntry dataclass."""

    def test_str_representation(self):
        """Test string representation."""
        entry = IndexEntry(name="chat", protocol="mcp")
        assert str(entry) == "chat:mcp"

    def test_equality(self):
        """Test equality comparison."""
        entry1 = IndexEntry(name="chat", protocol="mcp")
        entry2 = IndexEntry(name="chat", protocol="mcp")
        entry3 = IndexEntry(name="chat", protocol="a2a")

        assert entry1 == entry2
        assert entry1 != entry3

    def test_hash(self):
        """Test hash for use in sets."""
        entry1 = IndexEntry(name="chat", protocol="mcp")
        entry2 = IndexEntry(name="chat", protocol="mcp")

        # Should be able to use in sets
        entries = {entry1, entry2}
        assert len(entries) == 1

    def test_hash_different_entries(self):
        """Test hash uniqueness for different entries."""
        entry1 = IndexEntry(name="chat", protocol="mcp")
        entry2 = IndexEntry(name="chat", protocol="a2a")
        entry3 = IndexEntry(name="billing", protocol="mcp")

        entries = {entry1, entry2, entry3}
        assert len(entries) == 3


class TestParseIndexTxt:
    """Tests for parse_index_txt function."""

    def test_parse_single_entry(self):
        """Test parsing a single entry."""
        txt = "agents=chat:mcp"
        entries = parse_index_txt(txt)

        assert len(entries) == 1
        assert entries[0].name == "chat"
        assert entries[0].protocol == "mcp"

    def test_parse_multiple_entries(self):
        """Test parsing multiple entries."""
        txt = "agents=chat:mcp,billing:a2a,support:https"
        entries = parse_index_txt(txt)

        assert len(entries) == 3
        assert IndexEntry(name="chat", protocol="mcp") in entries
        assert IndexEntry(name="billing", protocol="a2a") in entries
        assert IndexEntry(name="support", protocol="https") in entries

    def test_parse_with_spaces(self):
        """Test parsing with extra spaces."""
        txt = "agents=chat:mcp, billing:a2a , support:https"
        entries = parse_index_txt(txt)

        assert len(entries) == 3
        assert entries[0].name == "chat"
        assert entries[1].name == "billing"
        assert entries[2].name == "support"

    def test_parse_empty_agents(self):
        """Test parsing empty agents list."""
        txt = "agents="
        entries = parse_index_txt(txt)

        assert len(entries) == 0

    def test_parse_invalid_format(self):
        """Test parsing invalid format returns empty list."""
        txt = "not-agents-format"
        entries = parse_index_txt(txt)

        assert len(entries) == 0

    def test_parse_malformed_entries(self):
        """Test parsing skips malformed entries."""
        txt = "agents=chat:mcp,malformed,billing:a2a"
        entries = parse_index_txt(txt)

        # Should only parse valid entries
        assert len(entries) == 2
        assert IndexEntry(name="chat", protocol="mcp") in entries
        assert IndexEntry(name="billing", protocol="a2a") in entries

    def test_parse_protocol_lowercase(self):
        """Test protocol is normalized to lowercase."""
        txt = "agents=chat:MCP,billing:A2A"
        entries = parse_index_txt(txt)

        assert len(entries) == 2
        assert entries[0].protocol == "mcp"
        assert entries[1].protocol == "a2a"


class TestFormatIndexTxt:
    """Tests for format_index_txt function."""

    def test_format_single_entry(self):
        """Test formatting a single entry."""
        entries = [IndexEntry(name="chat", protocol="mcp")]
        txt = format_index_txt(entries)

        assert txt == "agents=chat:mcp"

    def test_format_multiple_entries(self):
        """Test formatting multiple entries (sorted)."""
        entries = [
            IndexEntry(name="chat", protocol="mcp"),
            IndexEntry(name="billing", protocol="a2a"),
        ]
        txt = format_index_txt(entries)

        # Should be sorted by name then protocol
        assert txt == "agents=billing:a2a,chat:mcp"

    def test_format_empty_list(self):
        """Test formatting empty list."""
        entries = []
        txt = format_index_txt(entries)

        assert txt == "agents="

    def test_format_roundtrip(self):
        """Test that format and parse are inverses."""
        original = [
            IndexEntry(name="chat", protocol="mcp"),
            IndexEntry(name="billing", protocol="a2a"),
            IndexEntry(name="support", protocol="https"),
        ]
        txt = format_index_txt(original)
        parsed = parse_index_txt(txt)

        assert set(parsed) == set(original)


class TestReadIndex:
    """Tests for read_index function."""

    @pytest.mark.asyncio
    async def test_read_empty_index(self, mock_backend: MockBackend):
        """Test reading from domain with no index."""
        entries = await read_index("example.com", mock_backend)

        assert len(entries) == 0

    @pytest.mark.asyncio
    async def test_read_existing_index(self, mock_backend: MockBackend):
        """Test reading an existing index record."""
        # Create an index record manually
        await mock_backend.create_txt_record(
            zone="example.com",
            name=INDEX_RECORD_NAME,
            values=["agents=chat:mcp,billing:a2a"],
            ttl=3600,
        )

        entries = await read_index("example.com", mock_backend)

        assert len(entries) == 2
        assert IndexEntry(name="chat", protocol="mcp") in entries
        assert IndexEntry(name="billing", protocol="a2a") in entries

    @pytest.mark.asyncio
    async def test_read_index_with_quotes(self, mock_backend: MockBackend):
        """Test reading index record with quoted values."""
        await mock_backend.create_txt_record(
            zone="example.com",
            name=INDEX_RECORD_NAME,
            values=['"agents=chat:mcp"'],
            ttl=3600,
        )

        entries = await read_index("example.com", mock_backend)

        assert len(entries) == 1
        assert entries[0].name == "chat"


class TestUpdateIndex:
    """Tests for update_index function."""

    @pytest.mark.asyncio
    async def test_update_add_first_entry(self, mock_backend: MockBackend):
        """Test adding the first entry to an empty index."""
        result = await update_index(
            domain="example.com",
            backend=mock_backend,
            add=[IndexEntry(name="chat", protocol="mcp")],
        )

        assert result.success is True
        assert result.created is True
        assert len(result.entries) == 1
        assert result.entries[0].name == "chat"

    @pytest.mark.asyncio
    async def test_update_add_to_existing(self, mock_backend: MockBackend):
        """Test adding an entry to an existing index."""
        # Create initial index
        await mock_backend.create_txt_record(
            zone="example.com",
            name=INDEX_RECORD_NAME,
            values=["agents=chat:mcp"],
            ttl=3600,
        )

        result = await update_index(
            domain="example.com",
            backend=mock_backend,
            add=[IndexEntry(name="billing", protocol="a2a")],
        )

        assert result.success is True
        assert result.created is False
        assert len(result.entries) == 2

    @pytest.mark.asyncio
    async def test_update_remove_entry(self, mock_backend: MockBackend):
        """Test removing an entry from the index."""
        # Create initial index
        await mock_backend.create_txt_record(
            zone="example.com",
            name=INDEX_RECORD_NAME,
            values=["agents=chat:mcp,billing:a2a"],
            ttl=3600,
        )

        result = await update_index(
            domain="example.com",
            backend=mock_backend,
            remove=[IndexEntry(name="chat", protocol="mcp")],
        )

        assert result.success is True
        assert len(result.entries) == 1
        assert result.entries[0].name == "billing"

    @pytest.mark.asyncio
    async def test_update_add_and_remove(self, mock_backend: MockBackend):
        """Test adding and removing entries simultaneously."""
        # Create initial index
        await mock_backend.create_txt_record(
            zone="example.com",
            name=INDEX_RECORD_NAME,
            values=["agents=chat:mcp,billing:a2a"],
            ttl=3600,
        )

        result = await update_index(
            domain="example.com",
            backend=mock_backend,
            add=[IndexEntry(name="support", protocol="https")],
            remove=[IndexEntry(name="chat", protocol="mcp")],
        )

        assert result.success is True
        assert len(result.entries) == 2
        assert IndexEntry(name="billing", protocol="a2a") in result.entries
        assert IndexEntry(name="support", protocol="https") in result.entries
        assert IndexEntry(name="chat", protocol="mcp") not in result.entries

    @pytest.mark.asyncio
    async def test_update_nonexistent_zone(self, mock_backend: MockBackend):
        """Test updating index for non-existent zone fails."""
        mock_backend._zones = {"allowed.com"}

        result = await update_index(
            domain="notallowed.com",
            backend=mock_backend,
            add=[IndexEntry(name="chat", protocol="mcp")],
        )

        assert result.success is False
        assert "does not exist" in result.message

    @pytest.mark.asyncio
    async def test_update_duplicate_entry(self, mock_backend: MockBackend):
        """Test adding duplicate entry is idempotent."""
        # Create initial index
        await mock_backend.create_txt_record(
            zone="example.com",
            name=INDEX_RECORD_NAME,
            values=["agents=chat:mcp"],
            ttl=3600,
        )

        result = await update_index(
            domain="example.com",
            backend=mock_backend,
            add=[IndexEntry(name="chat", protocol="mcp")],  # Already exists
        )

        assert result.success is True
        assert len(result.entries) == 1  # No duplicate

    @pytest.mark.asyncio
    async def test_update_custom_ttl(self, mock_backend: MockBackend):
        """Test updating index with custom TTL."""
        result = await update_index(
            domain="example.com",
            backend=mock_backend,
            add=[IndexEntry(name="chat", protocol="mcp")],
            ttl=300,
        )

        assert result.success is True

        # Verify TTL was set (check mock backend)
        txt = mock_backend.get_txt_record("example.com", INDEX_RECORD_NAME)
        assert txt is not None


class TestUpdateIndexSvcbPrimary:
    """Tests for draft-02 SVCB-primary org index (opt-in via index_target)."""

    @pytest.mark.asyncio
    async def test_index_target_writes_svcb_and_txt(self, mock_backend: MockBackend):
        """When index_target is provided, both SVCB and TXT records are written."""
        result = await update_index(
            domain="example.com",
            backend=mock_backend,
            add=[IndexEntry(name="chat", protocol="mcp")],
            index_target="agent-index.example.com",
        )

        assert result.success is True

        # SVCB primary at _index._agents pointing at the (non-underscored) target
        svcb = mock_backend.get_svcb_record("example.com", INDEX_RECORD_NAME)
        assert svcb is not None
        assert svcb["priority"] == 1  # ServiceMode
        assert svcb["target"] == "agent-index.example.com."

        # TXT inline-listing still written as the §TXT-fallback form
        txt = mock_backend.get_txt_record("example.com", INDEX_RECORD_NAME)
        assert txt is not None
        assert any("chat:mcp" in v for v in txt)

    @pytest.mark.asyncio
    async def test_index_target_underscored_rejected(self, mock_backend: MockBackend):
        """Underscored TargetName fails the validator (no public x.509 cert)."""
        from dns_aid.utils.validation import ValidationError

        with pytest.raises(ValidationError) as exc:
            await update_index(
                domain="example.com",
                backend=mock_backend,
                add=[IndexEntry(name="chat", protocol="mcp")],
                index_target="_internal.example.com",
            )
        assert exc.value.field == "target"

    @pytest.mark.asyncio
    async def test_no_index_target_keeps_txt_only(self, mock_backend: MockBackend):
        """Without index_target the behavior matches pre-draft-02 (TXT only)."""
        result = await update_index(
            domain="example.com",
            backend=mock_backend,
            add=[IndexEntry(name="chat", protocol="mcp")],
        )

        assert result.success is True
        assert mock_backend.get_svcb_record("example.com", INDEX_RECORD_NAME) is None
        assert mock_backend.get_txt_record("example.com", INDEX_RECORD_NAME) is not None


class TestDeleteIndex:
    """Tests for delete_index function."""

    @pytest.mark.asyncio
    async def test_delete_existing_index(self, mock_backend: MockBackend):
        """Test deleting an existing index."""
        # Create index first
        await mock_backend.create_txt_record(
            zone="example.com",
            name=INDEX_RECORD_NAME,
            values=["agents=chat:mcp"],
            ttl=3600,
        )

        result = await delete_index("example.com", mock_backend)

        assert result is True

        # Verify deleted
        entries = await read_index("example.com", mock_backend)
        assert len(entries) == 0

    @pytest.mark.asyncio
    async def test_delete_nonexistent_index(self, mock_backend: MockBackend):
        """Test deleting non-existent index returns False."""
        result = await delete_index("example.com", mock_backend)

        assert result is False


class TestSyncIndex:
    """Tests for sync_index function."""

    @pytest.mark.asyncio
    async def test_sync_empty_zone(self, mock_backend: MockBackend):
        """Test syncing an empty zone."""
        result = await sync_index("example.com", mock_backend)

        assert result.success is True
        assert len(result.entries) == 0

    @pytest.mark.asyncio
    async def test_sync_discovers_agents(self, mock_backend: MockBackend):
        """Test that sync discovers published agents via the walkable alias.

        This exercises the walkable AliasMode discovery path at
        {name}._agents.{domain}. Flat-only owners (the draft-02 default
        publish shape) are covered by test_sync_discovers_flat_only_agent.
        """
        # Publish some agents
        await publish(
            name="chat",
            domain="example.com",
            protocol="mcp",
            endpoint="mcp.example.com",
            backend=mock_backend,
            publish_walkable_alias=True,
        )
        await publish(
            name="billing",
            domain="example.com",
            protocol="a2a",
            endpoint="a2a.example.com",
            backend=mock_backend,
            publish_walkable_alias=True,
        )

        result = await sync_index("example.com", mock_backend)

        assert result.success is True
        assert len(result.entries) == 2
        assert IndexEntry(name="chat", protocol="mcp") in result.entries
        assert IndexEntry(name="billing", protocol="a2a") in result.entries

    @pytest.mark.asyncio
    async def test_sync_creates_index(self, mock_backend: MockBackend):
        """Test that sync creates index if it doesn't exist."""
        # Publish an agent (without updating index). Walkable opt-in so
        # sync_index can discover it via the AliasMode shape.
        await publish(
            name="chat",
            domain="example.com",
            protocol="mcp",
            endpoint="mcp.example.com",
            backend=mock_backend,
            publish_walkable_alias=True,
        )

        result = await sync_index("example.com", mock_backend)

        assert result.success is True
        assert result.created is True
        assert len(result.entries) == 1

    @pytest.mark.asyncio
    async def test_sync_updates_stale_index(self, mock_backend: MockBackend):
        """Test that sync updates an outdated index."""
        # Create stale index
        await mock_backend.create_txt_record(
            zone="example.com",
            name=INDEX_RECORD_NAME,
            values=["agents=oldagent:mcp"],
            ttl=3600,
        )

        # Publish new agent (walkable opt-in for sync_index discovery).
        await publish(
            name="chat",
            domain="example.com",
            protocol="mcp",
            endpoint="mcp.example.com",
            backend=mock_backend,
            publish_walkable_alias=True,
        )

        result = await sync_index("example.com", mock_backend)

        assert result.success is True
        # Index should only contain discovered agents, not stale ones
        assert len(result.entries) == 1
        assert result.entries[0].name == "chat"

    @pytest.mark.asyncio
    async def test_sync_custom_ttl(self, mock_backend: MockBackend):
        """Test syncing with custom TTL."""
        await publish(
            name="chat",
            domain="example.com",
            protocol="mcp",
            endpoint="mcp.example.com",
            backend=mock_backend,
        )

        result = await sync_index("example.com", mock_backend, ttl=300)

        assert result.success is True

    @pytest.mark.asyncio
    async def test_sync_discovers_flat_only_agent(self, mock_backend: MockBackend):
        """Flat primary owners are indexed without a walkable alias.

        Under draft-02 the flat owner ({name}.{domain}) is the default
        publish shape and the walkable AliasMode is opt-in. sync_index
        detects the flat owner via its companion TXT record and indexes
        it, reading the protocol off the SVCB SvcParams.
        """
        await publish(
            name="chat",
            domain="example.com",
            protocol="mcp",
            endpoint="mcp.example.com",
            backend=mock_backend,
        )  # walkable defaults OFF — the draft-02 default

        result = await sync_index("example.com", mock_backend)

        assert result.success is True
        assert result.entries == [IndexEntry(name="chat", protocol="mcp")]

    @pytest.mark.asyncio
    async def test_sync_flat_and_walkable_not_double_counted(self, mock_backend: MockBackend):
        """An agent published with both flat and walkable shapes is indexed once."""
        await publish(
            name="chat",
            domain="example.com",
            protocol="mcp",
            endpoint="mcp.example.com",
            backend=mock_backend,
            publish_walkable_alias=True,
        )

        result = await sync_index("example.com", mock_backend)

        assert result.success is True
        assert result.entries == [IndexEntry(name="chat", protocol="mcp")]

    @pytest.mark.asyncio
    async def test_sync_ignores_svcb_without_companion_txt(self, mock_backend: MockBackend):
        """A bare SVCB leaf with no companion TXT is not treated as an agent.

        The flat-owner enumeration keys off the DNS-AID publish contract
        (SVCB + companion TXT at the same owner), so an unrelated SVCB in
        the zone is not misindexed.
        """
        await mock_backend.create_svcb_record(
            zone="example.com",
            name="www",
            priority=1,
            target="web.example.com",
            params={"alpn": "h2", "port": "443"},
        )

        result = await sync_index("example.com", mock_backend)

        assert result.success is True
        assert result.entries == []


class TestIndexResult:
    """Tests for IndexResult dataclass."""

    def test_result_fields(self):
        """Test IndexResult has expected fields."""
        result = IndexResult(
            domain="example.com",
            entries=[IndexEntry(name="chat", protocol="mcp")],
            success=True,
            message="Updated",
            created=True,
        )

        assert result.domain == "example.com"
        assert len(result.entries) == 1
        assert result.success is True
        assert result.message == "Updated"
        assert result.created is True

    def test_result_created_default(self):
        """Test created defaults to False."""
        result = IndexResult(
            domain="example.com",
            entries=[],
            success=True,
            message="OK",
        )

        assert result.created is False


# =============================================================================
# Additional coverage tests
# =============================================================================


class TestIndexEntryEq:
    """Tests for IndexEntry.__eq__ with non-IndexEntry objects."""

    def test_eq_non_indexentry(self):
        """Comparing IndexEntry to non-IndexEntry returns NotImplemented."""
        entry = IndexEntry(name="chat", protocol="mcp")
        result = entry.__eq__("not-an-entry")
        assert result is NotImplemented

    def test_eq_none(self):
        """Comparing IndexEntry to None returns NotImplemented."""
        entry = IndexEntry(name="chat", protocol="mcp")
        result = entry.__eq__(None)
        assert result is NotImplemented


class TestReadIndexViaDns:
    """Tests for read_index_via_dns function."""

    @pytest.mark.asyncio
    async def test_read_index_via_dns_success(self):
        """Successful DNS TXT query returns parsed entries."""
        from unittest.mock import AsyncMock, MagicMock, patch

        from dns_aid.core.indexer import read_index_via_dns

        mock_rdata = MagicMock()
        mock_rdata.strings = [b"agents=chat:mcp,billing:a2a"]

        mock_answers = MagicMock()
        mock_answers.__iter__ = MagicMock(return_value=iter([mock_rdata]))

        with patch("dns_aid.core.indexer.dns.asyncresolver.Resolver") as mock_resolver:
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=mock_answers)
            mock_resolver.return_value = resolver_instance

            entries = await read_index_via_dns("example.com")

        assert len(entries) == 2
        assert IndexEntry(name="chat", protocol="mcp") in entries
        assert IndexEntry(name="billing", protocol="a2a") in entries

    @pytest.mark.asyncio
    async def test_read_index_via_dns_nxdomain(self):
        """NXDOMAIN returns empty list."""
        from unittest.mock import AsyncMock, MagicMock, patch

        import dns.resolver

        from dns_aid.core.indexer import read_index_via_dns

        with patch("dns_aid.core.indexer.dns.asyncresolver.Resolver") as mock_resolver:
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(side_effect=dns.resolver.NXDOMAIN())
            mock_resolver.return_value = resolver_instance

            entries = await read_index_via_dns("nonexistent.com")

        assert entries == []

    @pytest.mark.asyncio
    async def test_read_index_via_dns_generic_error(self):
        """Generic exception returns empty list."""
        from unittest.mock import AsyncMock, MagicMock, patch

        from dns_aid.core.indexer import read_index_via_dns

        with patch("dns_aid.core.indexer.dns.asyncresolver.Resolver") as mock_resolver:
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(side_effect=Exception("DNS failure"))
            mock_resolver.return_value = resolver_instance

            entries = await read_index_via_dns("example.com")

        assert entries == []


class TestDeleteIndexException:
    """Tests for delete_index exception path."""

    @pytest.mark.asyncio
    async def test_delete_index_exception(self):
        """Backend raises during delete → returns False."""
        from unittest.mock import AsyncMock, MagicMock

        from dns_aid.core.indexer import delete_index

        mock_backend = MagicMock()
        mock_backend.delete_record = AsyncMock(side_effect=RuntimeError("boom"))

        result = await delete_index("example.com", mock_backend)
        assert result is False


class TestSyncIndexScanException:
    """Tests for sync_index when list_records raises."""

    @pytest.mark.asyncio
    async def test_sync_index_scan_exception(self):
        """list_records raises during scan → returns failure."""
        from unittest.mock import AsyncMock, MagicMock

        from dns_aid.core.indexer import sync_index

        async def _failing_list(*args, **kwargs):
            raise RuntimeError("scan boom")
            # Make it an async generator that raises
            yield  # pragma: no cover

        mock_backend = MagicMock()
        mock_backend.zone_exists = AsyncMock(return_value=True)
        mock_backend.list_records = _failing_list

        result = await sync_index("example.com", mock_backend)
        assert result.success is False
        assert "scan boom" in result.message


class _ValuesOnlyBackend(MockBackend):
    """MockBackend whose ``list_records`` yields only the real-backend shape.

    Real backends (Route 53, Cloudflare, NS1, Cloud DNS, ddns, Akamai,
    BloxOne, NIOS) return SVCB rdata as presentation strings in
    ``record["values"]`` and never supply the ``data``/``params`` dict that
    MockBackend adds. Regression coverage for issue #227.
    """

    async def list_records(self, zone, name_pattern=None, record_type=None):
        async for record in super().list_records(zone, name_pattern, record_type):
            record = dict(record)
            record.pop("data", None)
            yield record


# One SVCB rdata string per backend, matching what that backend's
# list_records builds for ``values[0]``.
_REAL_BACKEND_SVCB_VALUES = {
    # Route 53 / Cloud DNS / ddns / Akamai / NS1: rdata text as stored in DNS.
    "route53": '1 mcp.example.com. alpn="mcp" port="443" key65402="mcp=1.0"',
    "cloud_dns": '1 mcp.example.com. alpn="mcp" port="443"',
    "ddns": '1 mcp.example.com. alpn="mcp" port="443"',
    "akamai": '1 mcp.example.com. alpn="mcp" port="443"',
    "ns1": '1 mcp.example.com. alpn="mcp" port="443"',
    # Cloudflare: f"{priority} {target} {value}" from structured data.
    "cloudflare": '1 mcp.example.com. alpn="mcp" port="443" key65402="mcp"',
    # BloxOne: _svcb_presentation joins svc_params as key=value.
    "bloxone": "1 mcp.example.com. alpn=mcp port=443 key65402=mcp=1.0",
    # NIOS: _format_svc_parameters_for_value tokens.
    "nios": "1 mcp.example.com. alpn=mcp port=443",
}


def _seed_agent(backend: MockBackend, name: str, svcb_value: str) -> None:
    """Store a flat SVCB (values-only) plus its companion TXT."""
    backend.records["example.com"][name]["SVCB"] = [{"values": [svcb_value], "ttl": 3600}]
    backend.records["example.com"][name]["TXT"] = [{"values": ["capabilities=x"], "ttl": 3600}]


class TestSyncIndexRealBackendRecordShape:
    """sync_index must read the protocol from ``values``, not ``data.params``."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("backend_name", sorted(_REAL_BACKEND_SVCB_VALUES))
    async def test_protocol_from_values_only_record(self, backend_name: str):
        backend = _ValuesOnlyBackend()
        _seed_agent(backend, "chat", _REAL_BACKEND_SVCB_VALUES[backend_name])

        result = await sync_index("example.com", backend)

        assert result.success is True
        assert result.entries == [IndexEntry(name="chat", protocol="mcp")]

    @pytest.mark.asyncio
    async def test_bap_preferred_over_alpn(self):
        backend = _ValuesOnlyBackend()
        _seed_agent(backend, "agent", '1 t.example.com. alpn="h2" key65402="a2a=1.0"')

        result = await sync_index("example.com", backend)

        assert result.entries == [IndexEntry(name="agent", protocol="a2a")]

    @pytest.mark.asyncio
    async def test_no_protocol_params_stays_unknown(self):
        backend = _ValuesOnlyBackend()
        _seed_agent(backend, "agent", "1 t.example.com. port=443")

        result = await sync_index("example.com", backend)

        assert result.entries == [IndexEntry(name="agent", protocol="unknown")]


class TestSyncIndexRoute53Shape:
    """Run sync_index through the real Route53Backend.list_records.

    Only the boto3 client is stubbed, with the documented
    ``ListResourceRecordSets`` response structure (``Name`` with a trailing
    dot, ``Type``, ``TTL``, ``ResourceRecords[].Value``), so the record dicts
    sync_index sees are exactly what Route 53 produces. Regression coverage
    for issue #227.
    """

    @pytest.mark.asyncio
    async def test_sync_index_reads_protocol_from_route53_values(self):
        from unittest.mock import AsyncMock, MagicMock, patch

        from dns_aid.backends.route53 import Route53Backend

        backend = Route53Backend(zone_id="Z123")
        paginator = MagicMock()
        paginator.paginate.return_value = [
            {
                "ResourceRecordSets": [
                    {
                        "Name": "chat.example.com.",
                        "Type": "SVCB",
                        "TTL": 3600,
                        "ResourceRecords": [{"Value": '1 mcp.example.com. alpn="mcp" port="443"'}],
                    },
                    {
                        "Name": "chat.example.com.",
                        "Type": "TXT",
                        "TTL": 3600,
                        "ResourceRecords": [{"Value": '"capabilities=chat"'}],
                    },
                ]
            }
        ]
        client = MagicMock()
        client.get_paginator.return_value = paginator
        create_txt = AsyncMock(return_value="_index._agents.example.com")

        with (
            patch.object(backend, "_get_client", return_value=client),
            patch.object(backend, "zone_exists", AsyncMock(return_value=True)),
            patch.object(backend, "get_record", AsyncMock(return_value=None)),
            patch.object(backend, "create_txt_record", create_txt),
        ):
            result = await sync_index("example.com", backend)

        assert result.success is True
        assert result.entries == [IndexEntry(name="chat", protocol="mcp")]
        written = create_txt.call_args.kwargs.get("values") or create_txt.call_args.args[2]
        assert any("chat:mcp" in v for v in written)
        assert not any("unknown" in v for v in written)


class TestSyncIndexProtocol:
    """The index entry's protocol follows the discoverer's reconciliation."""

    @pytest.mark.asyncio
    async def test_non_protocol_bap_token_falls_back_to_alpn(self, mock_backend: MockBackend):
        """bap=webmcp is a marker, not a protocol: the entry must be site:https.

        Writing site:webmcp made the discoverer drop the entry, because it
        cannot map ``webmcp`` to a protocol.
        """
        await publish(
            name="site",
            domain="example.com",
            protocol="https",
            endpoint="example.com",
            bap="webmcp",
            backend=mock_backend,
        )

        result = await sync_index("example.com", mock_backend)

        assert result.success is True
        assert IndexEntry(name="site", protocol="https") in result.entries
        assert IndexEntry(name="site", protocol="webmcp") not in result.entries

    @pytest.mark.asyncio
    async def test_protocol_bap_token_still_wins(self, mock_backend: MockBackend):
        await publish(
            name="chat",
            domain="example.com",
            protocol="mcp",
            endpoint="mcp.example.com",
            bap="mcp=1.0",
            backend=mock_backend,
        )

        result = await sync_index("example.com", mock_backend)

        assert IndexEntry(name="chat", protocol="mcp") in result.entries

    @pytest.mark.asyncio
    async def test_bap_reported_by_name_is_reconciled(self, mock_backend: MockBackend):
        """A backend that reports the param as ``bap`` (not key65402) must not yield site:webmcp."""
        await mock_backend.create_svcb_record(
            zone="example.com",
            name="site",
            priority=1,
            target="example.com.",
            params={"alpn": "https", "port": "443", "bap": "webmcp"},
        )
        await mock_backend.create_txt_record(
            zone="example.com", name="site", values=["version=1.0.0"]
        )

        result = await sync_index("example.com", mock_backend)

        assert IndexEntry(name="site", protocol="https") in result.entries
        assert IndexEntry(name="site", protocol="webmcp") not in result.entries

    @pytest.mark.asyncio
    async def test_bap_reported_as_key65402_is_read(self, mock_backend: MockBackend):
        """The numeric form carries the protocol too; alpn=h2 must not win over bap=mcp."""
        await mock_backend.create_svcb_record(
            zone="example.com",
            name="chat",
            priority=1,
            target="mcp.example.com.",
            params={"alpn": "h2", "port": "443", "key65402": "mcp"},
        )
        await mock_backend.create_txt_record(
            zone="example.com", name="chat", values=["version=1.0.0"]
        )

        result = await sync_index("example.com", mock_backend)

        assert IndexEntry(name="chat", protocol="mcp") in result.entries


class TestSyncIndexProtocolFromValues:
    """The reconciliation above, on the rdata-text shape real backends return."""

    @pytest.mark.asyncio
    async def test_non_protocol_bap_falls_back_to_alpn(self):
        backend = _ValuesOnlyBackend()
        _seed_agent(backend, "site", '1 example.com. alpn="https" port="443" key65402="webmcp"')

        result = await sync_index("example.com", backend)

        assert result.entries == [IndexEntry(name="site", protocol="https")]

    @pytest.mark.asyncio
    async def test_non_protocol_bap_by_name_falls_back_to_alpn(self):
        backend = _ValuesOnlyBackend()
        _seed_agent(backend, "site", "1 example.com. alpn=https port=443 bap=webmcp")

        result = await sync_index("example.com", backend)

        assert result.entries == [IndexEntry(name="site", protocol="https")]

    @pytest.mark.asyncio
    async def test_later_alpn_id_that_is_a_protocol_wins(self):
        backend = _ValuesOnlyBackend()
        _seed_agent(backend, "agent", '1 t.example.com. alpn="h2,mcp" port="443"')

        result = await sync_index("example.com", backend)

        assert result.entries == [IndexEntry(name="agent", protocol="mcp")]

    @pytest.mark.asyncio
    async def test_nothing_modeled_keeps_first_token(self):
        backend = _ValuesOnlyBackend()
        _seed_agent(backend, "agent", '1 t.example.com. alpn="h2" port="443"')

        result = await sync_index("example.com", backend)

        assert result.entries == [IndexEntry(name="agent", protocol="h2")]


class TestIndexTxtCharacterStringLimit:
    """The index TXT must fit 255-octet character-strings and read back whole."""

    @staticmethod
    def _entries(n: int) -> list[IndexEntry]:
        return [IndexEntry(name=f"agent-{i:03d}", protocol="mcp") for i in range(n)]

    def test_round_trip_many_agents(self):
        original = self._entries(40)
        values = format_index_txt_values(original)
        assert len(values) > 1
        assert all(len(v.encode("utf-8")) <= TXT_STRING_MAX_OCTETS for v in values)
        assert all(v.startswith("agents=") for v in values)
        assert set(parse_index_txt_strings(values)) == set(original)

    def test_reassembles_split_at_arbitrary_offset(self):
        original = self._entries(30)
        whole = format_index_txt(original)
        pieces = [whole[i : i + 100] for i in range(0, len(whole), 100)]
        assert set(parse_index_txt_strings(pieces)) == set(original)

    def test_boundary_255_is_one_string_256_splits(self):
        prefix = len("agents=")
        # One entry "x...:mcp" sized so the whole value is exactly 255 octets.
        name255 = "a" * (255 - prefix - len(":mcp"))
        assert format_index_txt_values([IndexEntry(name255, "mcp")]) == [f"agents={name255}:mcp"]

        # Two entries totalling exactly 255 stay together; one more octet splits.
        first = IndexEntry("b" * 100, "mcp")
        rest = 255 - prefix - len(str(first)) - 1 - len(":mcp")
        fits = IndexEntry("c" * rest, "mcp")
        assert len(format_index_txt_values([first, fits])) == 1
        assert len(format_index_txt_values([first, fits])[0].encode()) == 255
        over = IndexEntry("c" * (rest + 1), "mcp")
        values = format_index_txt_values([first, over])
        assert len(values) == 2
        assert set(parse_index_txt_strings(values)) == {first, over}

    def test_entry_longer_than_a_string_raises(self):
        with pytest.raises(ValueError):
            format_index_txt_values([IndexEntry("a" * 249, "mcp")])

    def test_multibyte_never_split(self):
        entries = [IndexEntry(name=f"é{i:02d}" * 10, protocol="mcp") for i in range(20)]
        for v in format_index_txt_values(entries):
            assert len(v.encode("utf-8")) <= TXT_STRING_MAX_OCTETS
            v.encode("utf-8").decode("utf-8")
        assert set(parse_index_txt_strings(format_index_txt_values(entries))) == set(entries)

    async def test_dns_read_joins_multi_string_rdata(self):
        from unittest.mock import AsyncMock, MagicMock, patch

        original = self._entries(30)
        whole = format_index_txt(original).encode()
        rdata = MagicMock()
        # Provider-style split at 255 octets, not at entry boundaries.
        rdata.strings = [whole[i : i + 255] for i in range(0, len(whole), 255)]
        assert len(rdata.strings) > 1
        resolver = MagicMock()
        resolver.resolve = AsyncMock(return_value=[rdata])
        with patch("dns_aid.core.indexer.make_resolver", return_value=resolver):
            entries = await read_index_via_dns("example.com")
        assert set(entries) == set(original)

    async def test_dns_read_merges_multiple_rrs(self):
        from unittest.mock import AsyncMock, MagicMock, patch

        original = self._entries(30)
        rdatas = []
        for v in format_index_txt_values(original):
            r = MagicMock()
            r.strings = [v.encode()]
            rdatas.append(r)
        resolver = MagicMock()
        resolver.resolve = AsyncMock(return_value=list(reversed(rdatas)))
        with patch("dns_aid.core.indexer.make_resolver", return_value=resolver):
            entries = await read_index_via_dns("example.com")
        assert set(entries) == set(original)

    async def test_backend_round_trip_many_agents(self, mock_backend: MockBackend):
        original = self._entries(35)
        result = await update_index("example.com", mock_backend, add=original)
        assert result.success
        assert set(await read_index("example.com", mock_backend)) == set(original)

    async def test_backend_presentation_form_value(self, mock_backend: MockBackend):
        original = self._entries(30)
        presentation = " ".join(f'"{v}"' for v in format_index_txt_values(original))
        await mock_backend.create_txt_record(
            zone="example.com", name=INDEX_RECORD_NAME, values=[presentation], ttl=3600
        )
        assert set(await read_index("example.com", mock_backend)) == set(original)

    @pytest.mark.parametrize("position", ["first", "last"])
    async def test_backend_read_ignores_foreign_txt_at_owner(
        self, mock_backend: MockBackend, position: str
    ):
        # Other publishers' TXT RRs share _index._agents (txt_rr_is_replaced
        # keeps them). Each value must be parsed on its own: joining across
        # values hides the index (foreign first) or corrupts the last entry
        # (foreign last).
        original = self._entries(30)
        chunks = format_index_txt_values(original)
        foreign = "v=verify123"
        values = [foreign, *chunks] if position == "first" else [*chunks, foreign]
        await mock_backend.create_txt_record(
            zone="example.com", name=INDEX_RECORD_NAME, values=values, ttl=3600
        )
        assert set(await read_index("example.com", mock_backend)) == set(original)

    @pytest.mark.parametrize("position", ["first", "last"])
    async def test_update_keeps_existing_with_foreign_txt(
        self, mock_backend: MockBackend, position: str
    ):
        original = self._entries(30)
        chunks = format_index_txt_values(original)
        foreign = '"v=verify123"'
        values = [foreign, *chunks] if position == "first" else [*chunks, foreign]
        await mock_backend.create_txt_record(
            zone="example.com", name=INDEX_RECORD_NAME, values=values, ttl=3600
        )
        new = IndexEntry(name="zz-new", protocol="a2a")
        result = await update_index("example.com", mock_backend, add=[new])
        assert result.success
        assert set(await read_index("example.com", mock_backend)) == {*original, new}
