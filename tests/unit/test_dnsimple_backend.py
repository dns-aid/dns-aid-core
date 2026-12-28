# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Tests for dns_aid.backends.dnsimple module."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import dns.rdata
import httpx
import pytest

from dns_aid.backends.dnsimple import DEFAULT_BASE_URL, DNSimpleBackend, _decode_txt_content

DNSIMPLE_ENV_VARS = ("DNSIMPLE_TOKEN", "DNSIMPLE_ACCOUNT_ID", "DNSIMPLE_BASE_URL")


@pytest.fixture(autouse=True)
def _clear_dnsimple_env(monkeypatch):
    """Remove DNSimple environment variables so that tests are isolated."""
    for var in DNSIMPLE_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def _json_response(data: dict) -> MagicMock:
    """Make a mock 200 response with a DNSimple ``data`` envelope."""
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"data": data}
    mock_response.raise_for_status = MagicMock()
    return mock_response


def _whoami_response(account: dict | None, user: dict | None = None) -> MagicMock:
    """Make a mock response for GET /v2/whoami."""
    return _json_response({"user": user, "account": account})


class TestDecodeTXTContent:
    """Tests for _decode_txt_content."""

    @pytest.mark.parametrize(
        "content",
        [
            '"a\\032b"',
            '"\\065\\066\\067"',
            '"description=a\\032b"',
            '"x\\0329"',
            '"a\\032b" "c\\\\d"',
            '"say \\"hi\\"\\033"',
        ],
        ids=["space", "letters", "description", "digit-after-escape", "mixed", "quote-and-decimal"],
    )
    def test_decodes_rfc1035_decimal_escapes(self, content):
        """Test that a \\DDD escape is decoded to one octet, as RFC 1035 section 5.1 tells.

        The result must agree with the dnspython parser.
        """
        expected = b"".join(dns.rdata.from_text("IN", "TXT", content).strings)

        assert _decode_txt_content(content).encode("ascii") == expected

    def test_decodes_utf8_octets(self):
        """Test that \\DDD escapes of UTF-8 octets decode to the UTF-8 text."""
        assert _decode_txt_content('"caf\\195\\169"') == "café"

    def test_keeps_invalid_utf8_octets_distinct(self):
        """Test that octets that are not valid UTF-8 do not decode to the same value."""
        first = _decode_txt_content('"a\\255"')
        second = _decode_txt_content('"a\\254"')

        assert first != second
        assert first.encode("utf-8", errors="surrogateescape") == b"a\xff"

    @pytest.mark.parametrize(
        ("content", "expected"),
        [('"\\256"', "256"), ('"\\03x"', "03x"), ('"\\\\032"', "\\032")],
        ids=["above-255", "not-three-digits", "escaped-backslash-before-digits"],
    )
    def test_other_escapes_drop_the_backslash(self, content, expected):
        """Test that a backslash that does not start a \\DDD escape escapes one character."""
        assert _decode_txt_content(content) == expected


class TestDNSimpleBackendInit:
    """Tests for DNSimpleBackend initialization."""

    def test_init_with_token(self):
        """Test initialization with token."""
        backend = DNSimpleBackend(token="test-token-123")
        assert backend._token == "test-token-123"

    def test_init_with_account_id(self):
        """Test initialization with account ID."""
        backend = DNSimpleBackend(token="token", account_id="149004")
        assert backend._account_id == "149004"

    def test_init_with_base_url(self):
        """Test initialization with custom base URL."""
        backend = DNSimpleBackend(token="token", base_url="https://api.sandbox.dnsimple.com")
        assert backend._base_url == "https://api.sandbox.dnsimple.com"

    def test_init_strips_trailing_slash_from_base_url(self):
        """Test that trailing slash is stripped from base URL."""
        backend = DNSimpleBackend(token="token", base_url="https://api.sandbox.dnsimple.com/")
        assert backend._base_url == "https://api.sandbox.dnsimple.com"

    def test_init_from_env_token(self):
        """Test token from environment variable."""
        with patch.dict("os.environ", {"DNSIMPLE_TOKEN": "env-token"}):
            backend = DNSimpleBackend()
            assert backend._token == "env-token"

    def test_init_from_env_account_id(self):
        """Test account ID from environment variable."""
        with patch.dict(
            "os.environ",
            {"DNSIMPLE_TOKEN": "token", "DNSIMPLE_ACCOUNT_ID": "12345"},
        ):
            backend = DNSimpleBackend()
            assert backend._account_id == "12345"

    def test_init_from_env_base_url(self):
        """Test base URL from environment variable."""
        with patch.dict(
            "os.environ",
            {
                "DNSIMPLE_TOKEN": "token",
                "DNSIMPLE_BASE_URL": "https://api.sandbox.dnsimple.com/",
            },
        ):
            backend = DNSimpleBackend()
            assert backend._base_url == "https://api.sandbox.dnsimple.com"

    def test_init_explicit_args_override_env(self):
        """Test that explicit arguments take precedence over env vars."""
        with patch.dict(
            "os.environ",
            {
                "DNSIMPLE_TOKEN": "env-token",
                "DNSIMPLE_ACCOUNT_ID": "111",
                "DNSIMPLE_BASE_URL": "https://env.example.com",
            },
        ):
            backend = DNSimpleBackend(
                token="arg-token",
                account_id="222",
                base_url="https://arg.example.com",
            )
            assert backend._token == "arg-token"
            assert backend._account_id == "222"
            assert backend._base_url == "https://arg.example.com"

    def test_init_defaults(self):
        """Test default values."""
        backend = DNSimpleBackend(token="token")
        assert backend._client is None
        assert backend._zone_cache == {}
        assert backend._account_id is None
        assert backend._base_url == "https://api.dnsimple.com"
        assert DEFAULT_BASE_URL == "https://api.dnsimple.com"

    def test_init_without_credentials_does_not_raise(self):
        """Test that constructor does not validate credentials."""
        backend = DNSimpleBackend()
        assert backend._token is None
        assert backend._account_id is None
        assert backend._client is None


class TestDNSimpleBackendProperties:
    """Tests for DNSimpleBackend properties."""

    def test_name_property(self):
        """Test name property returns 'dnsimple'."""
        backend = DNSimpleBackend(token="token")
        assert backend.name == "dnsimple"

    def test_supports_private_svcb_keys(self):
        """Test that DNSimple supports private-use SVCB keys."""
        backend = DNSimpleBackend(token="token")
        assert backend.supports_private_svcb_keys is True


class TestDNSimpleBackendClient:
    """Tests for httpx client creation."""

    @pytest.mark.asyncio
    async def test_get_client_creates_client(self):
        """Test that _get_client creates httpx client with auth headers."""
        backend = DNSimpleBackend(token="test-token")

        client = await backend._get_client()

        assert isinstance(client, httpx.AsyncClient)
        assert client.headers["Authorization"] == "Bearer test-token"
        assert client.headers["Accept"] == "application/json"
        assert client.headers["Content-Type"] == "application/json"
        assert "dns-aid" in client.headers["User-Agent"]

        await backend.close()

    @pytest.mark.asyncio
    async def test_get_client_uses_base_url(self):
        """Test that client uses the configured base URL."""
        backend = DNSimpleBackend(token="test-token", base_url="https://api.sandbox.dnsimple.com/")

        client = await backend._get_client()

        assert str(client.base_url).rstrip("/") == "https://api.sandbox.dnsimple.com"

        await backend.close()

    @pytest.mark.asyncio
    async def test_get_client_uses_default_base_url(self):
        """Test that client uses the default base URL."""
        backend = DNSimpleBackend(token="test-token")

        client = await backend._get_client()

        assert str(client.base_url).rstrip("/") == "https://api.dnsimple.com"

        await backend.close()

    @pytest.mark.asyncio
    async def test_get_client_caches_client(self):
        """Test that client is cached."""
        backend = DNSimpleBackend(token="test-token")

        client1 = await backend._get_client()
        client2 = await backend._get_client()

        assert client1 is client2

        await backend.close()

    def test_get_client_recreates_client_for_new_event_loop(self):
        """Test that a new event loop gets a new client (CLI uses asyncio.run() more than once)."""
        backend = DNSimpleBackend(token="test-token")
        # Keep both loops open until the end. The backend compares id(loop),
        # and a new loop can get the id of a loop that was freed.
        loop1 = asyncio.new_event_loop()
        loop2 = asyncio.new_event_loop()
        try:
            client1 = loop1.run_until_complete(backend._get_client())
            client2 = loop2.run_until_complete(backend._get_client())

            assert client2 is not client1
            assert client1.is_closed
            assert backend._client is client2

            loop2.run_until_complete(backend.close())
        finally:
            loop1.close()
            loop2.close()

    @pytest.mark.asyncio
    async def test_get_client_raises_without_token(self):
        """Test that missing token raises ValueError."""
        backend = DNSimpleBackend()
        backend._token = None

        with pytest.raises(ValueError, match="token not configured"):
            await backend._get_client()


class TestDNSimpleBackendAccountId:
    """Tests for account ID resolution."""

    @pytest.mark.asyncio
    async def test_get_account_id_configured(self):
        """Test that configured account ID is returned without HTTP calls."""
        backend = DNSimpleBackend(token="token", account_id="149004")

        mock_client = AsyncMock()
        mock_client.get = AsyncMock()

        with patch.object(backend, "_get_client", return_value=mock_client):
            account_id = await backend._get_account_id()
            assert account_id == "149004"
            mock_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_get_account_id_from_whoami(self):
        """Test account ID lookup from whoami endpoint."""
        backend = DNSimpleBackend(token="token")

        mock_response = _whoami_response({"id": 149004, "email": "ops@example.com"})

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_response)

        with patch.object(backend, "_get_client", return_value=mock_client):
            account_id = await backend._get_account_id()
            assert account_id == "149004"
            assert isinstance(account_id, str)
            mock_client.get.assert_called_once()
            assert mock_client.get.call_args[0][0] == "/v2/whoami"

    @pytest.mark.asyncio
    async def test_get_account_id_caches_result(self):
        """Test that account ID from whoami is cached."""
        backend = DNSimpleBackend(token="token")

        mock_response = _whoami_response({"id": 149004, "email": "ops@example.com"})

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_response)

        with patch.object(backend, "_get_client", return_value=mock_client):
            first = await backend._get_account_id()
            second = await backend._get_account_id()
            assert first == second == "149004"
            assert backend._account_id == "149004"
            mock_client.get.assert_called_once()

    @pytest.mark.asyncio
    async def test_get_account_id_user_token_raises(self):
        """Test that a user token (no account in whoami) raises ValueError."""
        backend = DNSimpleBackend(token="token")

        mock_response = _whoami_response(None, user={"id": 1, "email": "user@example.com"})

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_response)

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(ValueError, match="DNSIMPLE_ACCOUNT_ID"),
        ):
            await backend._get_account_id()


class TestDNSimpleBackendRequestTarget:
    """The backend sends the token only to the zone paths, and only over https."""

    @pytest.mark.asyncio
    async def test_domain_is_one_path_segment(self):
        domain = "example.com/../../../2/zones/victim.com"
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            data = [] if request.url.path.endswith("/records") else {"id": 1}
            return httpx.Response(
                200, json={"data": data, "pagination": {"current_page": 1, "total_pages": 1}}
            )

        backend = DNSimpleBackend(token="token", account_id="149004")
        async with httpx.AsyncClient(
            base_url=DEFAULT_BASE_URL, transport=httpx.MockTransport(handler)
        ) as client:
            with patch.object(backend, "_get_client", return_value=client):
                await backend.delete_record(domain, "chat", "TXT")

        zone_path = b"/v2/149004/zones/example.com%2F..%2F..%2F..%2F2%2Fzones%2Fvictim.com"
        assert [r.url.raw_path.split(b"?")[0] for r in requests] == [
            zone_path,
            zone_path + b"/records",
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("base_url", ["http://api.dnsimple.com", "api.dnsimple.com"])
    async def test_base_url_without_https_is_refused(self, base_url):
        backend = DNSimpleBackend(token="token", base_url=base_url)
        with pytest.raises(ValueError, match="https://"):
            await backend._get_client()
        assert backend._client is None

    @pytest.mark.asyncio
    async def test_base_url_scheme_is_not_case_sensitive(self):
        backend = DNSimpleBackend(token="token", base_url="HTTPS://api.dnsimple.com")
        assert await backend._get_client() is not None
        await backend.close()


class TestDNSimpleBackendZone:
    """Tests for zone resolution."""

    @pytest.mark.asyncio
    async def test_get_zone_from_cache(self):
        """Test that cached zone is returned."""
        backend = DNSimpleBackend(token="token", account_id="149004")
        backend._zone_cache["example.com"] = {"id": 1, "name": "example.com"}

        mock_client = AsyncMock()
        mock_client.get = AsyncMock()

        with patch.object(backend, "_get_client", return_value=mock_client):
            zone = await backend._get_zone("example.com")
            assert zone == {"id": 1, "name": "example.com"}
            mock_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_get_zone_from_api(self):
        """Test zone lookup from API."""
        backend = DNSimpleBackend(token="token", account_id="149004")

        mock_response = _json_response({"id": 1, "account_id": 149004, "name": "example.com"})

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_response)

        with patch.object(backend, "_get_client", return_value=mock_client):
            zone = await backend._get_zone("example.com")
            assert zone == {"id": 1, "account_id": 149004, "name": "example.com"}
            assert backend._zone_cache["example.com"] == zone
            assert mock_client.get.call_args[0][0] == "/v2/149004/zones/example.com"

    @pytest.mark.asyncio
    async def test_get_zone_normalizes_name(self):
        """Test that zone name is lowercased and trailing dot is stripped."""
        backend = DNSimpleBackend(token="token", account_id="149004")

        mock_response = _json_response({"id": 1, "name": "example.com"})

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_response)

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend._get_zone("Example.COM.")
            assert mock_client.get.call_args[0][0] == "/v2/149004/zones/example.com"
            assert "example.com" in backend._zone_cache

    @pytest.mark.asyncio
    async def test_get_zone_strips_trailing_dot(self):
        """Test that trailing dots are stripped for cache lookup."""
        backend = DNSimpleBackend(token="token", account_id="149004")
        backend._zone_cache["example.com"] = {"id": 1, "name": "example.com"}

        zone = await backend._get_zone("example.com.")
        assert zone == {"id": 1, "name": "example.com"}

    @pytest.mark.asyncio
    async def test_get_zone_uses_cache_on_second_call(self):
        """Test that second lookup does not call the API."""
        backend = DNSimpleBackend(token="token", account_id="149004")

        mock_response = _json_response({"id": 1, "name": "example.com"})

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_response)

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend._get_zone("example.com")
            await backend._get_zone("example.com")
            mock_client.get.assert_called_once()

    @pytest.mark.asyncio
    async def test_get_zone_not_found(self):
        """Test zone lookup when zone does not exist."""
        backend = DNSimpleBackend(token="token", account_id="149004")

        mock_response = MagicMock()
        mock_response.status_code = 404

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_response)

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(ValueError, match="No zone found"),
        ):
            await backend._get_zone("notfound.com")

    @pytest.mark.asyncio
    async def test_get_zone_propagates_server_errors(self):
        """Test that non-404 errors propagate from raise_for_status."""
        backend = DNSimpleBackend(token="token", account_id="149004")

        mock_500 = MagicMock()
        mock_500.status_code = 500
        mock_500.raise_for_status = MagicMock(
            side_effect=httpx.HTTPStatusError(
                "Server Error", request=MagicMock(), response=mock_500
            )
        )

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_500)

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError),
        ):
            await backend._get_zone("example.com")
        assert "example.com" not in backend._zone_cache


class TestDNSimpleBackendZoneExists:
    """Tests for zone_exists."""

    @pytest.mark.asyncio
    async def test_zone_exists_true(self):
        """Test zone_exists returns True when zone is found."""
        backend = DNSimpleBackend(token="token", account_id="149004")

        with patch.object(
            backend, "_get_zone", AsyncMock(return_value={"id": 1, "name": "example.com"})
        ):
            assert await backend.zone_exists("example.com") is True

    @pytest.mark.asyncio
    async def test_zone_exists_false_on_value_error(self):
        """Test zone_exists returns False when zone is not found."""
        backend = DNSimpleBackend(token="token", account_id="149004")

        with patch.object(backend, "_get_zone", AsyncMock(side_effect=ValueError("No zone found"))):
            assert await backend.zone_exists("notfound.com") is False

    @pytest.mark.asyncio
    async def test_zone_exists_false_on_http_error(self):
        """Test zone_exists returns False on HTTP status errors."""
        backend = DNSimpleBackend(token="token", account_id="149004")

        error = httpx.HTTPStatusError("Unauthorized", request=MagicMock(), response=MagicMock())
        with patch.object(backend, "_get_zone", AsyncMock(side_effect=error)):
            assert await backend.zone_exists("example.com") is False

    @pytest.mark.asyncio
    async def test_zone_exists_false_on_other_error(self):
        """Test zone_exists returns False on unexpected errors."""
        backend = DNSimpleBackend(token="token", account_id="149004")

        with patch.object(backend, "_get_zone", AsyncMock(side_effect=httpx.ConnectError("boom"))):
            assert await backend.zone_exists("example.com") is False


class TestDNSimpleBackendClose:
    """Tests for close."""

    @pytest.mark.asyncio
    async def test_close_closes_client(self):
        """Test that close closes the client and clears it."""
        backend = DNSimpleBackend(token="token")

        mock_client = AsyncMock()
        backend._client = mock_client

        await backend.close()

        mock_client.aclose.assert_awaited_once()
        assert backend._client is None

    @pytest.mark.asyncio
    async def test_close_after_get_client(self):
        """Test close after a real client is created."""
        backend = DNSimpleBackend(token="token")
        await backend._get_client()

        await backend.close()

        assert backend._client is None

    @pytest.mark.asyncio
    async def test_close_without_client(self):
        """Test that close is safe when no client exists."""
        backend = DNSimpleBackend(token="token")

        await backend.close()

        assert backend._client is None


RECORDS_PATH = "/v2/149004/zones/example.com/records"

# An SVCB record of the same agent protocol, thus a publish replaces it.
OLD_MCP_SVCB = '1 old.example.com alpn="mcp" port="443"'


def _records_page(records: list[dict], current_page: int = 1, total_pages: int = 1) -> MagicMock:
    """Make a mock 200 response for GET .../records with pagination."""
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": records,
        "pagination": {
            "current_page": current_page,
            "per_page": 100,
            "total_entries": len(records),
            "total_pages": total_pages,
        },
    }
    mock_response.raise_for_status = MagicMock()
    return mock_response


def _record(record_id: int, name: str = "chat", rtype: str = "SVCB", content: str = "") -> dict:
    """Make a DNSimple record dict."""
    return {
        "id": record_id,
        "zone_id": "example.com",
        "name": name,
        "type": rtype,
        "content": content,
        "ttl": 3600,
    }


def _status_response(status_code: int, data: dict | None = None) -> MagicMock:
    """Make a mock response with a status code. Error codes raise in raise_for_status."""
    mock_response = MagicMock()
    mock_response.status_code = status_code
    mock_response.json.return_value = {"data": data} if data is not None else {}
    if status_code >= 400:
        mock_response.raise_for_status = MagicMock(
            side_effect=httpx.HTTPStatusError(
                f"HTTP {status_code}", request=MagicMock(), response=mock_response
            )
        )
    else:
        mock_response.raise_for_status = MagicMock()
    return mock_response


def _make_backend() -> DNSimpleBackend:
    """Make a backend with a configured account and a cached zone."""
    backend = DNSimpleBackend(token="token", account_id="149004")
    backend._zone_cache["example.com"] = {"id": 1, "name": "example.com"}
    return backend


def _make_client(
    pages: list[MagicMock] | None = None,
    delete_responses: list[MagicMock] | None = None,
    post_response: MagicMock | None = None,
    post_responses: list[MagicMock] | None = None,
    patch_responses: list[MagicMock] | None = None,
) -> tuple[AsyncMock, list[tuple]]:
    """Make a mock client. Return the client and an ordered list of HTTP events."""
    events: list[tuple] = []
    pages = list(pages) if pages is not None else [_records_page([])]
    delete_responses = list(delete_responses) if delete_responses is not None else []
    post_responses = list(post_responses) if post_responses is not None else []
    patch_responses = list(patch_responses) if patch_responses is not None else []
    next_id = iter(range(900, 1000))

    async def _get(path, *args, **kwargs):
        events.append(("GET", path, kwargs.get("params")))
        return pages.pop(0)

    async def _delete(path, *args, **kwargs):
        events.append(("DELETE", path))
        if delete_responses:
            return delete_responses.pop(0)
        return _status_response(204)

    async def _post(path, *args, **kwargs):
        events.append(("POST", path, kwargs.get("json")))
        if post_responses:
            return post_responses.pop(0)
        if post_response is not None:
            return post_response
        return _status_response(201, {"id": next(next_id), **(kwargs.get("json") or {})})

    async def _patch(path, *args, **kwargs):
        events.append(("PATCH", path, kwargs.get("json")))
        if patch_responses:
            return patch_responses.pop(0)
        return _status_response(200, {"id": int(path.rsplit("/", 1)[1])})

    mock_client = AsyncMock()
    mock_client.get = AsyncMock(side_effect=_get)
    mock_client.delete = AsyncMock(side_effect=_delete)
    mock_client.post = AsyncMock(side_effect=_post)
    mock_client.patch = AsyncMock(side_effect=_patch)
    return mock_client, events


def _posts(events: list[tuple]) -> list[tuple]:
    return [e for e in events if e[0] == "POST"]


def _patches(events: list[tuple]) -> list[tuple]:
    return [e for e in events if e[0] == "PATCH"]


def _deletes(events: list[tuple]) -> list[tuple]:
    return [e for e in events if e[0] == "DELETE"]


def _gets(events: list[tuple]) -> list[tuple]:
    return [e for e in events if e[0] == "GET"]


def _assert_deletes_last(events: list[tuple]) -> None:
    """Assert that all DELETE requests come after all PATCH and POST requests."""
    methods = [e[0] for e in events]
    writes = [i for i, m in enumerate(methods) if m in ("PATCH", "POST")]
    deletes = [i for i, m in enumerate(methods) if m == "DELETE"]
    if writes and deletes:
        assert min(deletes) > max(writes)


class TestDNSimpleBackendCreateSVCB:
    """Tests for create_svcb_record."""

    @pytest.mark.asyncio
    async def test_create_svcb_replaces_existing_in_place(self):
        """Test that the first existing SVCB record is updated and the others are deleted."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [_record(11, content=OLD_MCP_SVCB), _record(12, content=OLD_MCP_SVCB)]
                )
            ],
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            fqdn = await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target="chat.example.com.",
                params={"alpn": "mcp", "port": "443", "key65400": "https://x/cap.json"},
                ttl=300,
            )

        assert fqdn == "chat.example.com"

        gets = _gets(events)
        assert len(gets) >= 1
        assert gets[0][1] == RECORDS_PATH
        assert gets[0][2]["name"] == "chat"
        assert gets[0][2]["type"] == "SVCB"

        assert _patches(events) == [
            (
                "PATCH",
                f"{RECORDS_PATH}/11",
                {
                    "content": '1 chat.example.com alpn="mcp" port="443" '
                    'key65400="https://x/cap.json"',
                    "ttl": 300,
                },
            )
        ]
        assert _posts(events) == []
        assert _deletes(events) == [("DELETE", f"{RECORDS_PATH}/12")]
        _assert_deletes_last(events)

    @pytest.mark.asyncio
    async def test_create_svcb_alias_mode_empty_params(self):
        """Test AliasMode content with no params has no trailing space."""
        backend = _make_backend()
        mock_client, events = _make_client()

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=0,
                target="chat.example.com.",
                params={},
                ttl=300,
            )

        assert _posts(events)[0][2]["content"] == "0 chat.example.com"

    @pytest.mark.asyncio
    async def test_create_svcb_root_target_unchanged(self):
        """Test that root target '.' is sent as-is."""
        backend = _make_backend()
        mock_client, events = _make_client()

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target=".",
                params={"alpn": "mcp"},
                ttl=300,
            )

        assert _posts(events)[0][2]["content"] == '1 . alpn="mcp"'

    @pytest.mark.asyncio
    @pytest.mark.parametrize("value", ['say "hi"', "a\\b"], ids=["double-quote", "backslash"])
    async def test_create_svcb_refuses_quote_or_backslash_in_value(self, value):
        """Test that a param value with a double quote or a backslash is refused.

        The DNSimple API cannot keep these characters in an SVCB param value.
        The backend must refuse the value before it changes a record.
        """
        backend = _make_backend()
        mock_client, events = _make_client(pages=[_records_page([_record(11)])])

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(ValueError, match="key65400"),
        ):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target="chat.example.com.",
                params={"alpn": "mcp", "key65400": value},
                ttl=300,
            )

        assert _patches(events) == []
        assert _posts(events) == []
        assert _deletes(events) == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "target",
        [
            'agent.example.test key65400="injected"',
            'agent.example.test. key65400="injected"',
            "agent.example.test key65400=injected",
            "agent.example.test\tkey65400=injected",
            "agent.example.test\nkey65400=injected",
            'agent"example.test',
            "agent\\032example.test",
            "agent.example.test\n",
            "agent.example.test.\n",
            "agent\n.example.test",
        ],
        ids=[
            "space-quoted-param",
            "trailing-dot-space-quoted-param",
            "space-unquoted-param",
            "tab",
            "newline",
            "double-quote",
            "backslash",
            "trailing-lf",
            "trailing-dot-lf",
            "lf-at-label-end",
        ],
    )
    async def test_create_svcb_refuses_target_that_is_not_one_name(self, target):
        """Test that a target that is not one DNS TargetName is refused.

        A target with whitespace, a double quote or a backslash changes the
        SvcParams of the SVCB content. The backend must refuse the target
        before it sends a request.
        """
        backend = _make_backend()
        mock_client, events = _make_client(pages=[_records_page([_record(11)])])

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(ValueError, match="target"),
        ):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target=target,
                params={"alpn": "mcp", "port": "443"},
                ttl=300,
            )

        assert events == []

    @pytest.mark.asyncio
    async def test_create_svcb_target_without_trailing_dot_unchanged(self):
        """Test that a target without a trailing dot is sent unchanged."""
        backend = _make_backend()
        mock_client, events = _make_client()

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target="svc.example.net",
                params={"alpn": "mcp"},
                ttl=300,
            )

        assert _posts(events)[0][2]["content"] == '1 svc.example.net alpn="mcp"'

    @pytest.mark.asyncio
    async def test_create_svcb_with_sub_labels(self):
        """Test that a name with sub-labels is sent as a relative name."""
        backend = _make_backend()
        mock_client, events = _make_client()

        with patch.object(backend, "_get_client", return_value=mock_client):
            fqdn = await backend.create_svcb_record(
                zone="example.com",
                name="chat._agents",
                priority=1,
                target="chat.example.com.",
                params={"alpn": "mcp"},
                ttl=300,
            )

        assert fqdn == "chat._agents.example.com"
        assert _gets(events)[0][2]["name"] == "chat._agents"
        assert _posts(events)[0][2]["name"] == "chat._agents"

    @pytest.mark.asyncio
    async def test_create_svcb_normalizes_zone(self):
        """Test that zone name is lowercased and trailing dot is stripped in paths."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[_records_page([_record(5, content=OLD_MCP_SVCB)])]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            fqdn = await backend.create_svcb_record(
                zone="Example.COM.",
                name="chat",
                priority=1,
                target="chat.example.com.",
                params={"alpn": "mcp"},
                ttl=300,
            )

        assert fqdn == "chat.example.com"
        assert _gets(events)[0][1] == RECORDS_PATH
        assert _patches(events)[0][1] == f"{RECORDS_PATH}/5"
        assert _deletes(events) == []

    @pytest.mark.asyncio
    async def test_create_svcb_no_existing_records_no_delete(self):
        """Test that no DELETE is made when no records exist."""
        backend = _make_backend()
        mock_client, events = _make_client(pages=[_records_page([])])

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target="chat.example.com.",
                params={"alpn": "mcp"},
                ttl=300,
            )

        mock_client.delete.assert_not_called()
        assert len(_posts(events)) == 1

    @pytest.mark.asyncio
    async def test_create_svcb_follows_pagination(self):
        """Test that records on all pages are replaced."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [_record(21, content=OLD_MCP_SVCB), _record(22, content=OLD_MCP_SVCB)],
                    current_page=1,
                    total_pages=2,
                ),
                _records_page([_record(23, content=OLD_MCP_SVCB)], current_page=2, total_pages=2),
            ],
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target="chat.example.com.",
                params={"alpn": "mcp"},
                ttl=300,
            )

        gets = _gets(events)
        assert len(gets) == 2
        assert all(g[1] == RECORDS_PATH for g in gets)
        assert gets[1][2]["page"] == 2
        assert [p[1] for p in _patches(events)] == [f"{RECORDS_PATH}/21"]
        assert sorted(d[1] for d in _deletes(events)) == [
            f"{RECORDS_PATH}/22",
            f"{RECORDS_PATH}/23",
        ]
        assert _posts(events) == []

    @pytest.mark.asyncio
    async def test_create_svcb_post_error_propagates(self):
        """Test that a failed POST raises HTTPStatusError."""
        backend = _make_backend()
        mock_client, _events = _make_client(post_response=_status_response(400))

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError),
        ):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target="chat.example.com.",
                params={"alpn": "mcp"},
                ttl=300,
            )

    @pytest.mark.asyncio
    async def test_create_svcb_patch_error_keeps_existing_record(self):
        """Test that a refused update does not delete the existing SVCB record."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[_records_page([_record(11, content='1 old.example.com alpn="mcp"')])],
            patch_responses=[_status_response(422)],
        )

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError),
        ):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target="new.example.com.",
                params={"alpn": "mcp"},
                ttl=300,
            )

        assert len(_patches(events)) == 1
        assert _deletes(events) == []
        assert _posts(events) == []


class TestDNSimpleBackendCreateTXT:
    """Tests for create_txt_record."""

    @pytest.mark.asyncio
    async def test_create_txt_replaces_existing_and_posts_each_value(self):
        """Test that existing TXT records are deleted and one record is posted per value."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(31, rtype="TXT", content='"capabilities=old"'),
                        _record(32, rtype="TXT", content='"version=0.9.0"'),
                    ]
                )
            ],
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            fqdn = await backend.create_txt_record(
                zone="example.com",
                name="chat",
                values=["version=1.0.0", 'description=Say "hi"'],
                ttl=300,
            )

        assert fqdn == "chat.example.com"

        gets = _gets(events)
        assert gets[0][1] == RECORDS_PATH
        assert gets[0][2]["name"] == "chat"
        assert gets[0][2]["type"] == "TXT"

        assert _patches(events) == [
            ("PATCH", f"{RECORDS_PATH}/31", {"content": "version=1.0.0", "ttl": 300}),
            ("PATCH", f"{RECORDS_PATH}/32", {"content": 'description=Say "hi"', "ttl": 300}),
        ]
        assert _posts(events) == []
        assert _deletes(events) == []

    @pytest.mark.asyncio
    async def test_create_txt_keeps_equal_values_and_creates_new_values(self):
        """Test that an equal value is kept and a new value is created after the updates."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(31, rtype="TXT", content='"version=1.0.0"'),
                        _record(32, rtype="TXT", content='"capabilities=search"'),
                        _record(33, rtype="TXT", content='"category=old"'),
                    ]
                )
            ],
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_txt_record(
                zone="example.com",
                name="chat",
                values=["capabilities=chat", "version=1.0.0", "realm=test", "a=b"],
                ttl=3600,
            )

        # 31 has an equal value and TTL: no request.
        assert _patches(events) == [
            ("PATCH", f"{RECORDS_PATH}/32", {"content": "capabilities=chat", "ttl": 3600}),
            ("PATCH", f"{RECORDS_PATH}/33", {"content": "realm=test", "ttl": 3600}),
        ]
        assert _posts(events) == [
            ("POST", RECORDS_PATH, {"name": "chat", "type": "TXT", "content": "a=b", "ttl": 3600}),
        ]
        assert _deletes(events) == []

    @pytest.mark.asyncio
    async def test_create_txt_decimal_escape_is_not_equal_to_digits(self):
        """Test that a stored \\DDD escape is not equal to a value with the same digits.

        The stored content '"description=a\\032b"' means "description=a b".
        The new value "description=a032b" is different. Thus, the backend
        must update the record.
        """
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page([_record(31, rtype="TXT", content='"description=a\\032b"')]),
            ],
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_txt_record(
                zone="example.com",
                name="chat",
                values=["description=a032b"],
                ttl=3600,
            )

        assert _patches(events) == [
            ("PATCH", f"{RECORDS_PATH}/31", {"content": "description=a032b", "ttl": 3600}),
        ]

    @pytest.mark.asyncio
    async def test_create_txt_keeps_value_equal_to_decimal_escape(self):
        """Test that a stored \\DDD escape is equal to the decoded value.

        The stored content '"description=a\\032b"' means "description=a b".
        The backend must not send a request for the equal value.
        """
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page([_record(31, rtype="TXT", content='"description=a\\032b"')]),
            ],
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_txt_record(
                zone="example.com",
                name="chat",
                values=["description=a b"],
                ttl=3600,
            )

        assert _patches(events) == []
        assert _posts(events) == []
        assert _deletes(events) == []

    @pytest.mark.asyncio
    async def test_create_txt_equal_value_with_other_ttl_updates_ttl_only(self):
        """Test that an equal value with a different TTL gets a TTL-only update."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[_records_page([_record(31, rtype="TXT", content='"version=1.0.0"')])],
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_txt_record(
                zone="example.com", name="chat", values=["version=1.0.0"], ttl=300
            )

        assert _patches(events) == [("PATCH", f"{RECORDS_PATH}/31", {"ttl": 300})]
        assert _posts(events) == []
        assert _deletes(events) == []

    @pytest.mark.asyncio
    async def test_create_txt_fewer_values_deletes_extra_records_last(self):
        """Test that existing records with no new value are deleted after the updates."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(31, rtype="TXT", content='"description=1"'),
                        _record(32, rtype="TXT", content='"use_cases=2"'),
                    ]
                )
            ],
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_txt_record(
                zone="example.com", name="chat", values=["c=3"], ttl=3600
            )

        assert _patches(events) == [
            ("PATCH", f"{RECORDS_PATH}/31", {"content": "c=3", "ttl": 3600}),
        ]
        assert _deletes(events) == [("DELETE", f"{RECORDS_PATH}/32")]
        _assert_deletes_last(events)

    @pytest.mark.asyncio
    async def test_create_txt_post_error_undoes_changes(self):
        """Test that a failed POST deletes the created records and restores the updated ones."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(31, rtype="TXT", content='"capabilities=search"'),
                        _record(32, rtype="TXT", content='"version=1.0.0"'),
                    ]
                )
            ],
            post_responses=[
                _status_response(201, {"id": 901}),
                _status_response(400),
            ],
        )

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError),
        ):
            await backend.create_txt_record(
                zone="example.com",
                name="chat",
                values=["capabilities=chat", "version=2.0.0", "a=b", "bad"],
                ttl=3600,
            )

        # Undo: delete the created record 901, then restore 31 and 32.
        assert _deletes(events) == [("DELETE", f"{RECORDS_PATH}/901")]
        assert _patches(events)[2:] == [
            ("PATCH", f"{RECORDS_PATH}/31", {"content": '"capabilities=search"', "ttl": 3600}),
            ("PATCH", f"{RECORDS_PATH}/32", {"content": '"version=1.0.0"', "ttl": 3600}),
        ]

    @pytest.mark.asyncio
    async def test_create_txt_undo_keeps_literal_quotes(self):
        """Test that the undo sends the old API content, so literal quotes stay."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[_records_page([_record(31, rtype="TXT", content='"description=\\"quoted\\""')])],
            post_responses=[_status_response(400)],
        )

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError),
        ):
            await backend.create_txt_record(
                zone="example.com", name="chat", values=["a=1", "bad"], ttl=3600
            )

        assert _patches(events) == [
            ("PATCH", f"{RECORDS_PATH}/31", {"content": "a=1", "ttl": 3600}),
            ("PATCH", f"{RECORDS_PATH}/31", {"content": '"description=\\"quoted\\""', "ttl": 3600}),
        ]

    @pytest.mark.asyncio
    async def test_create_txt_undo_error_does_not_hide_first_error(self):
        """Test that a failed undo request is logged and the first error is raised."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[_records_page([_record(31, rtype="TXT", content='"description=1"')])],
            post_responses=[_status_response(422)],
            delete_responses=[],
            patch_responses=[_status_response(200, {"id": 31}), _status_response(500)],
        )

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError) as exc_info,
        ):
            await backend.create_txt_record(
                zone="example.com", name="chat", values=["b=2", "c=3"], ttl=3600
            )

        assert exc_info.value.response.status_code == 422
        assert len(_patches(events)) == 2

    @pytest.mark.asyncio
    async def test_create_txt_delete_error_undoes_changes(self):
        """Test that a failed DELETE in the last step puts the old record set back.

        The undo restores the updated record and creates the deleted records
        again. A record that was already gone (404) is not created again.
        """
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(31, rtype="TXT", content='"capabilities=search"'),
                        _record(32, rtype="TXT", content='"version=1.0.0"'),
                        _record(33, rtype="TXT", content='"category=prod"'),
                        _record(34, rtype="TXT", content='"use_cases=eu"'),
                    ]
                )
            ],
            delete_responses=[
                _status_response(204),
                _status_response(404),
                _status_response(500),
            ],
        )

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError) as exc_info,
        ):
            await backend.create_txt_record(
                zone="example.com", name="chat", values=["capabilities=chat"], ttl=3600
            )

        assert exc_info.value.response.status_code == 500
        assert _deletes(events) == [
            ("DELETE", f"{RECORDS_PATH}/32"),
            ("DELETE", f"{RECORDS_PATH}/33"),
            ("DELETE", f"{RECORDS_PATH}/34"),
        ]
        assert _patches(events) == [
            ("PATCH", f"{RECORDS_PATH}/31", {"content": "capabilities=chat", "ttl": 3600}),
            ("PATCH", f"{RECORDS_PATH}/31", {"content": '"capabilities=search"', "ttl": 3600}),
        ]
        assert _posts(events) == [
            (
                "POST",
                RECORDS_PATH,
                {"name": "chat", "type": "TXT", "content": '"version=1.0.0"', "ttl": 3600},
            ),
        ]
        # The undo restores the updated record before it creates a deleted record.
        methods = [e[0] for e in events]
        assert methods.index("POST") > methods.index("PATCH", methods.index("DELETE"))

    @pytest.mark.asyncio
    @pytest.mark.parametrize("undo_status", [404, 500])
    async def test_create_txt_undo_delete_error_does_not_hide_first_error(self, undo_status):
        """Test that the undo continues when the DELETE of a created record fails.

        A 404 is not an error (the record is already gone). Another error is
        logged. In both cases, the undo restores the updated record and the
        first error is raised.
        """
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[_records_page([_record(31, rtype="TXT", content='"description=1"')])],
            post_responses=[_status_response(201, {"id": 901}), _status_response(422)],
            delete_responses=[_status_response(undo_status)],
        )

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError) as exc_info,
        ):
            await backend.create_txt_record(
                zone="example.com", name="chat", values=["b=2", "c=3", "d=4"], ttl=3600
            )

        assert exc_info.value.response.status_code == 422
        assert _deletes(events) == [("DELETE", f"{RECORDS_PATH}/901")]
        assert _patches(events)[-1] == (
            "PATCH",
            f"{RECORDS_PATH}/31",
            {"content": '"description=1"', "ttl": 3600},
        )

    @pytest.mark.asyncio
    async def test_create_txt_undo_create_error_does_not_hide_first_error(self):
        """Test that the undo continues when a deleted record cannot be created again."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(31, rtype="TXT", content='"description=1"'),
                        _record(32, rtype="TXT", content='"use_cases=2"'),
                        _record(33, rtype="TXT", content='"category=3"'),
                    ]
                )
            ],
            delete_responses=[_status_response(204), _status_response(500)],
            post_responses=[_status_response(422)],
        )

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError) as exc_info,
        ):
            await backend.create_txt_record(
                zone="example.com", name="chat", values=["description=1"]
            )

        assert exc_info.value.response.status_code == 500
        assert _posts(events) == [
            (
                "POST",
                RECORDS_PATH,
                {"name": "chat", "type": "TXT", "content": '"use_cases=2"', "ttl": 3600},
            ),
        ]


class TestDNSimpleBackendDeleteRecord:
    """Tests for delete_record."""

    @pytest.mark.asyncio
    async def test_delete_record_deletes_all_matches(self):
        """Test that all records at name and type are deleted."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[_records_page([_record(41, rtype="TXT"), _record(42, rtype="TXT")])],
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            result = await backend.delete_record(zone="example.com", name="chat", record_type="TXT")

        assert result is True
        gets = _gets(events)
        assert gets[0][1] == RECORDS_PATH
        assert gets[0][2]["name"] == "chat"
        assert gets[0][2]["type"] == "TXT"
        assert _deletes(events) == [
            ("DELETE", f"{RECORDS_PATH}/41"),
            ("DELETE", f"{RECORDS_PATH}/42"),
        ]
        mock_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_delete_record_not_found_returns_false(self):
        """Test that False is returned and no DELETE is made when no records exist."""
        backend = _make_backend()
        mock_client, _events = _make_client(pages=[_records_page([])])

        with patch.object(backend, "_get_client", return_value=mock_client):
            result = await backend.delete_record(zone="example.com", name="chat", record_type="TXT")

        assert result is False
        mock_client.delete.assert_not_called()

    @pytest.mark.asyncio
    async def test_delete_record_tolerates_404(self):
        """Test that a 404 on a DELETE (record already gone) is not raised."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[_records_page([_record(51, rtype="TXT"), _record(52, rtype="TXT")])],
            delete_responses=[_status_response(404), _status_response(204)],
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            result = await backend.delete_record(zone="example.com", name="chat", record_type="TXT")

        assert result is True
        assert len(_deletes(events)) == 2

    @pytest.mark.asyncio
    async def test_delete_record_other_errors_propagate(self):
        """Test that non-404 DELETE errors raise HTTPStatusError."""
        backend = _make_backend()
        mock_client, _events = _make_client(
            pages=[_records_page([_record(61, rtype="TXT")])],
            delete_responses=[_status_response(500)],
        )

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError),
        ):
            await backend.delete_record(zone="example.com", name="chat", record_type="TXT")


async def _collect(backend: DNSimpleBackend, zone: str = "example.com", **kwargs) -> list[dict]:
    """Collect all records that list_records yields."""
    return [record async for record in backend.list_records(zone=zone, **kwargs)]


class TestDNSimpleBackendListRecords:
    """Tests for list_records."""

    @pytest.mark.asyncio
    async def test_list_records_requests_records_path_with_per_page(self):
        """Test that list_records gets the records path with per_page=100 and no type filter."""
        backend = _make_backend()
        mock_client, events = _make_client(pages=[_records_page([])])

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        assert records == []
        gets = _gets(events)
        assert len(gets) == 1
        assert gets[0][1] == RECORDS_PATH
        params = gets[0][2]
        assert params["per_page"] == 100
        assert params.get("page", 1) == 1
        assert "type" not in params

    @pytest.mark.asyncio
    async def test_list_records_passes_type_filter(self):
        """Test that list_records sends the type param when record_type is given."""
        backend = _make_backend()
        mock_client, events = _make_client(pages=[_records_page([])])

        with patch.object(backend, "_get_client", return_value=mock_client):
            await _collect(backend, record_type="SVCB")

        gets = _gets(events)
        assert len(gets) == 1
        assert gets[0][2]["type"] == "SVCB"
        assert gets[0][2]["per_page"] == 100

    @pytest.mark.asyncio
    async def test_list_records_follows_all_pages(self):
        """Test that list_records follows pages 1..total_pages."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [_record(1, name="_a._mcp._agents", content="1 a.example.com")],
                    current_page=1,
                    total_pages=3,
                ),
                _records_page(
                    [_record(2, name="_b._mcp._agents", content="1 b.example.com")],
                    current_page=2,
                    total_pages=3,
                ),
                _records_page(
                    [_record(3, name="_c._mcp._agents", content="1 c.example.com")],
                    current_page=3,
                    total_pages=3,
                ),
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        gets = _gets(events)
        assert [g[2]["page"] for g in gets] == [1, 2, 3]
        assert all(g[1] == RECORDS_PATH for g in gets)
        assert [r["name"] for r in records] == [
            "_a._mcp._agents",
            "_b._mcp._agents",
            "_c._mcp._agents",
        ]

    @pytest.mark.asyncio
    async def test_list_records_groups_by_name_and_type(self):
        """Test that records are grouped by (name, type) in first-seen order."""
        backend = _make_backend()
        first_txt = _record(11, name="_chat._mcp._agents", rtype="TXT", content='"version=1.0.0"')
        first_txt["ttl"] = 300
        mock_client, _events = _make_client(
            pages=[
                _records_page(
                    [
                        first_txt,
                        _record(
                            12,
                            name="_chat._mcp._agents",
                            rtype="SVCB",
                            content='1 mcp.example.com alpn="mcp" port="443"',
                        ),
                        _record(
                            13, name="_chat._mcp._agents", rtype="TXT", content='"protocol=mcp"'
                        ),
                    ]
                )
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        assert records == [
            {
                "name": "_chat._mcp._agents",
                "fqdn": "_chat._mcp._agents.example.com",
                "type": "TXT",
                "ttl": 300,
                "values": ["version=1.0.0", "protocol=mcp"],
            },
            {
                "name": "_chat._mcp._agents",
                "fqdn": "_chat._mcp._agents.example.com",
                "type": "SVCB",
                "ttl": 3600,
                "values": ['1 mcp.example.com alpn="mcp" port="443"'],
            },
        ]

    @pytest.mark.asyncio
    async def test_list_records_groups_across_pages(self):
        """Test that records with the same name and type on different pages are one group."""
        backend = _make_backend()
        mock_client, _events = _make_client(
            pages=[
                _records_page(
                    [_record(1, name="_chat._mcp._agents", rtype="TXT", content='"a=1"')],
                    current_page=1,
                    total_pages=2,
                ),
                _records_page(
                    [_record(2, name="_chat._mcp._agents", rtype="TXT", content='"b=2"')],
                    current_page=2,
                    total_pages=2,
                ),
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        assert len(records) == 1
        assert records[0]["values"] == ["a=1", "b=2"]

    @pytest.mark.asyncio
    async def test_list_records_apex_name(self):
        """Test that an apex record has name "@" and the zone as fqdn."""
        backend = _make_backend()
        mock_client, _events = _make_client(
            pages=[_records_page([_record(1, name="", rtype="TXT", content='"v=spf1 -all"')])]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        assert len(records) == 1
        assert records[0]["name"] == "@"
        assert records[0]["fqdn"] == "example.com"
        assert records[0]["values"] == ["v=spf1 -all"]

    @pytest.mark.asyncio
    async def test_list_records_decodes_txt_escapes(self):
        """Test that TXT values are decoded from presentation format."""
        backend = _make_backend()
        mock_client, _events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(
                            1,
                            name="_chat._mcp._agents",
                            rtype="TXT",
                            content='"description=Say \\"hi\\" to the agent"',
                        ),
                        _record(
                            2,
                            name="_chat._mcp._agents",
                            rtype="TXT",
                            content='"path=C:\\\\agents"',
                        ),
                    ]
                )
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        assert records[0]["values"] == [
            'description=Say "hi" to the agent',
            "path=C:\\agents",
        ]

    @pytest.mark.asyncio
    async def test_list_records_decodes_txt_decimal_escapes(self):
        """Test that a \\DDD escape in TXT content is decoded to one character."""
        backend = _make_backend()
        mock_client, _events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(
                            1,
                            name="_chat._mcp._agents",
                            rtype="TXT",
                            content='"description=a\\032b"',
                        ),
                    ]
                )
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        assert records[0]["values"] == ["description=a b"]

    @pytest.mark.asyncio
    async def test_list_records_joins_txt_character_strings(self):
        """Test that several character-strings in one TXT record become one value."""
        backend = _make_backend()
        mock_client, _events = _make_client(
            pages=[
                _records_page(
                    [_record(1, name="_chat._mcp._agents", rtype="TXT", content='"aaa" "bbb"')]
                )
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        assert records[0]["values"] == ["aaabbb"]

    @pytest.mark.asyncio
    async def test_list_records_bare_txt_unchanged(self):
        """Test that unquoted TXT content is returned unchanged."""
        backend = _make_backend()
        mock_client, _events = _make_client(
            pages=[
                _records_page(
                    [_record(1, name="_chat._mcp._agents", rtype="TXT", content="version=1.0.0")]
                )
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        assert records[0]["values"] == ["version=1.0.0"]

    @pytest.mark.asyncio
    async def test_list_records_svcb_content_unchanged(self):
        """Test that SVCB content is returned as the API gives it."""
        backend = _make_backend()
        content = (
            '1 mcp.example.com mandatory="alpn,port" alpn="mcp" port="443" '
            'key65400="https://x/cap.json"'
        )
        mock_client, _events = _make_client(
            pages=[_records_page([_record(1, name="_chat._mcp._agents", content=content)])]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        assert records[0]["values"] == [content]

    @pytest.mark.asyncio
    async def test_list_records_name_pattern_filters_by_fqdn_substring(self):
        """Test that name_pattern yields only groups whose fqdn contains the pattern."""
        backend = _make_backend()
        mock_client, _events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(1, name="_index._agents", rtype="TXT", content='"agents=chat:mcp"'),
                        _record(2, name="_chat._mcp._agents", content="1 mcp.example.com"),
                        _record(3, name="www", rtype="CNAME", content="example.com"),
                    ]
                )
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend, name_pattern="_index._agents")

        assert len(records) == 1
        assert records[0]["name"] == "_index._agents"
        assert records[0]["fqdn"] == "_index._agents.example.com"
        assert records[0]["values"] == ["agents=chat:mcp"]

    @pytest.mark.asyncio
    async def test_list_records_normalizes_zone(self):
        """Test that the zone name is lowercased and the trailing dot is removed."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page([_record(1, name="_chat._mcp._agents", content="1 a.example.com")])
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend, zone="Example.COM.")

        assert _gets(events)[0][1] == RECORDS_PATH
        assert records[0]["fqdn"] == "_chat._mcp._agents.example.com"

    @pytest.mark.asyncio
    async def test_list_records_zone_not_found_yields_nothing(self):
        """Test that a 404 for the zone yields no records and raises no exception."""
        backend = _make_backend()
        mock_client, _events = _make_client(pages=[_status_response(404)])

        with patch.object(backend, "_get_client", return_value=mock_client):
            records = await _collect(backend)

        assert records == []


class TestDNSimpleBackendGetRecord:
    """Tests for get_record."""

    @pytest.mark.asyncio
    async def test_get_record_uses_one_filtered_lookup(self):
        """Test that get_record makes one GET filtered by name and type."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(
                            1,
                            name="_chat._mcp._agents",
                            content='1 mcp.example.com alpn="mcp" port="443"',
                        )
                    ]
                )
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            result = await backend.get_record(
                zone="example.com", name="_chat._mcp._agents", record_type="SVCB"
            )

        gets = _gets(events)
        assert len(gets) == 1
        assert gets[0][1] == RECORDS_PATH
        assert gets[0][2]["name"] == "_chat._mcp._agents"
        assert gets[0][2]["type"] == "SVCB"
        assert gets[0][2]["page"] == 1
        assert gets[0][2]["per_page"] == 100
        assert result == {
            "name": "_chat._mcp._agents",
            "fqdn": "_chat._mcp._agents.example.com",
            "type": "SVCB",
            "ttl": 3600,
            "values": ['1 mcp.example.com alpn="mcp" port="443"'],
        }

    @pytest.mark.asyncio
    async def test_get_record_decodes_txt_values(self):
        """Test that get_record returns one decoded value for each TXT record."""
        backend = _make_backend()
        first = _record(1, name="_chat._mcp._agents", rtype="TXT", content='"version=1.0.0"')
        first["ttl"] = 600
        mock_client, _events = _make_client(
            pages=[
                _records_page(
                    [
                        first,
                        _record(
                            2,
                            name="_chat._mcp._agents",
                            rtype="TXT",
                            content='"description=Say \\"hi\\" to the agent"',
                        ),
                        _record(3, name="_chat._mcp._agents", rtype="TXT", content='"aaa" "bbb"'),
                    ]
                )
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            result = await backend.get_record(
                zone="example.com", name="_chat._mcp._agents", record_type="TXT"
            )

        assert result is not None
        assert result["fqdn"] == "_chat._mcp._agents.example.com"
        assert result["type"] == "TXT"
        assert result["ttl"] == 600
        assert result["values"] == [
            "version=1.0.0",
            'description=Say "hi" to the agent',
            "aaabbb",
        ]

    @pytest.mark.asyncio
    async def test_get_record_decodes_txt_decimal_escapes(self):
        """Test that get_record decodes a \\DDD escape in TXT content."""
        backend = _make_backend()
        mock_client, _events = _make_client(
            pages=[
                _records_page(
                    [
                        _record(
                            1,
                            name="_chat._mcp._agents",
                            rtype="TXT",
                            content='"description=a\\032b"',
                        ),
                    ]
                )
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            result = await backend.get_record(
                zone="example.com", name="_chat._mcp._agents", record_type="TXT"
            )

        assert result is not None
        assert result["values"] == ["description=a b"]

    @pytest.mark.asyncio
    async def test_get_record_follows_pages(self):
        """Test that get_record follows all pages of the filtered lookup."""
        backend = _make_backend()
        mock_client, events = _make_client(
            pages=[
                _records_page(
                    [_record(1, name="_chat._mcp._agents", rtype="TXT", content='"a=1"')],
                    current_page=1,
                    total_pages=2,
                ),
                _records_page(
                    [_record(2, name="_chat._mcp._agents", rtype="TXT", content='"b=2"')],
                    current_page=2,
                    total_pages=2,
                ),
            ]
        )

        with patch.object(backend, "_get_client", return_value=mock_client):
            result = await backend.get_record(
                zone="example.com", name="_chat._mcp._agents", record_type="TXT"
            )

        gets = _gets(events)
        assert [g[2]["page"] for g in gets] == [1, 2]
        assert all(g[2]["name"] == "_chat._mcp._agents" for g in gets)
        assert all(g[2]["type"] == "TXT" for g in gets)
        assert result is not None
        assert result["values"] == ["a=1", "b=2"]

    @pytest.mark.asyncio
    async def test_get_record_not_found_returns_none(self):
        """Test that get_record returns None when no records match."""
        backend = _make_backend()
        mock_client, events = _make_client(pages=[_records_page([])])

        with patch.object(backend, "_get_client", return_value=mock_client):
            result = await backend.get_record(
                zone="example.com", name="_chat._mcp._agents", record_type="SVCB"
            )

        assert result is None
        gets = _gets(events)
        assert len(gets) == 1
        assert gets[0][2]["name"] == "_chat._mcp._agents"
        assert gets[0][2]["type"] == "SVCB"

    @pytest.mark.asyncio
    async def test_get_record_other_errors_propagate(self):
        """Test that a 500 on the lookup raises HTTPStatusError and does not return None."""
        backend = _make_backend()
        mock_client, _events = _make_client(pages=[_status_response(500)])

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            pytest.raises(httpx.HTTPStatusError),
        ):
            await backend.get_record(
                zone="example.com", name="_chat._mcp._agents", record_type="SVCB"
            )


def _rate_limited_response(reset_at: int) -> MagicMock:
    """Make a mock 429 response with the DNSimple rate-limit headers."""
    mock_response = _status_response(429)
    mock_response.headers = httpx.Headers(
        {
            "X-RateLimit-Limit": "2400",
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": str(reset_at),
        }
    )
    return mock_response


class TestDNSimpleBackendRateLimit:
    """Tests for the handling of DNSimple rate limits (HTTP 429)."""

    @pytest.mark.asyncio
    async def test_create_svcb_retries_after_single_429(self):
        """Test that a single 429 does not make the publish fail.

        DNSimple sends X-RateLimit-Reset with a 429. The backend must wait
        and send the request again. It must not raise the error and undo
        the changes.
        """
        import time

        backend = _make_backend()
        mock_client, events = _make_client(
            post_responses=[
                _rate_limited_response(int(time.time())),
                _status_response(201, {"id": 900}),
            ],
        )

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            patch("asyncio.sleep", new=AsyncMock()),
        ):
            fqdn = await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target="chat.example.com.",
                params={"alpn": "mcp", "port": "443"},
                ttl=300,
            )

        assert fqdn == "chat.example.com"
        content = '1 chat.example.com alpn="mcp" port="443"'
        expected_post = (
            "POST",
            RECORDS_PATH,
            {"name": "chat", "type": "SVCB", "content": content, "ttl": 300},
        )
        assert _posts(events) == [expected_post, expected_post]
        assert _deletes(events) == []

    @pytest.mark.asyncio
    async def test_waits_until_rate_limit_reset(self):
        """Test that the backend waits until the time in X-RateLimit-Reset."""
        backend = _make_backend()
        now = 1_800_000_000.0
        mock_client, events = _make_client(
            post_responses=[_rate_limited_response(int(now) + 5)],
        )
        sleep = AsyncMock()

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            patch("dns_aid.backends.dnsimple.time.time", return_value=now),
            patch("asyncio.sleep", new=sleep),
        ):
            await backend.create_txt_record(zone="example.com", name="chat", values=["a=1"])

        sleep.assert_awaited_once_with(5.0)
        assert len(_posts(events)) == 2

    @pytest.mark.asyncio
    async def test_does_not_retry_when_reset_is_too_late(self):
        """Test that a 429 is raised at once when the window resets too late.

        A retry before the reset time also gets a 429.
        """
        backend = _make_backend()
        now = 1_800_000_000.0
        mock_client, events = _make_client(
            post_responses=[_rate_limited_response(int(now) + 3600)],
        )
        sleep = AsyncMock()

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            patch("dns_aid.backends.dnsimple.time.time", return_value=now),
            patch("asyncio.sleep", new=sleep),
            pytest.raises(httpx.HTTPStatusError) as exc_info,
        ):
            await backend.create_txt_record(zone="example.com", name="chat", values=["a=1"])

        assert exc_info.value.response.status_code == 429
        sleep.assert_not_awaited()
        assert len(_posts(events)) == 1

    @pytest.mark.asyncio
    async def test_raises_429_after_max_retries_with_backoff(self):
        """Test exponential backoff without X-RateLimit-Reset, then the 429 is raised."""
        backend = _make_backend()
        responses = [_status_response(429) for _ in range(4)]
        for response in responses:
            response.headers = httpx.Headers()
        mock_client, events = _make_client(post_responses=responses)
        sleep = AsyncMock()

        with (
            patch.object(backend, "_get_client", return_value=mock_client),
            patch("asyncio.sleep", new=sleep),
            pytest.raises(httpx.HTTPStatusError) as exc_info,
        ):
            await backend.create_txt_record(zone="example.com", name="chat", values=["a=1"])

        assert exc_info.value.response.status_code == 429
        assert [c.args[0] for c in sleep.await_args_list] == [1.0, 2.0, 4.0]
        assert len(_posts(events)) == 4


class TestDNSimpleBackendFactoryWiring:
    """create_backend("dnsimple") wiring and env registry contract."""

    def test_create_backend_returns_dnsimple_backend(self, monkeypatch):
        """create_backend("dnsimple") returns DNSimpleBackend."""
        from dns_aid.backends import create_backend

        monkeypatch.setenv("DNSIMPLE_TOKEN", "test-token")
        backend = create_backend("dnsimple")
        assert isinstance(backend, DNSimpleBackend)

    def test_registry_entry_exists(self):
        """The CLI backend registry has a "dnsimple" entry."""
        from dns_aid.cli.backends import BACKEND_REGISTRY

        info = BACKEND_REGISTRY["dnsimple"]
        assert info.name == "dnsimple"
        assert info.display_name == "DNSimple"

    def test_dnsimple_token_in_required_env_registry(self):
        """DNSIMPLE_TOKEN is a required env var in the CLI registry."""
        from dns_aid.cli.backends import BACKEND_REGISTRY

        assert "DNSIMPLE_TOKEN" in BACKEND_REGISTRY["dnsimple"].required_env

    def test_optional_env_in_registry(self):
        """DNSIMPLE_ACCOUNT_ID and DNSIMPLE_BASE_URL are optional env vars."""
        from dns_aid.cli.backends import BACKEND_REGISTRY

        optional_env = BACKEND_REGISTRY["dnsimple"].optional_env
        assert "DNSIMPLE_ACCOUNT_ID" in optional_env
        assert "DNSIMPLE_BASE_URL" in optional_env

    def test_optional_dep_in_registry(self):
        """The pip extra for the DNSimple backend is "dnsimple"."""
        from dns_aid.cli.backends import BACKEND_REGISTRY

        assert BACKEND_REGISTRY["dnsimple"].optional_dep == "dnsimple"


class TestDNSimpleSVCBComparison:
    """The API sorts SvcParams and quotes all values, so text never matches.

    Without a parsed comparison, step 1 of ``_replace_records`` never keeps
    an existing SVCB record: every republish of an unchanged agent writes,
    and with two existing records the PATCH of the other one to an equal
    value is refused by the API.
    """

    SENT = '1 chat.example.com alpn="mcp" port="443" mandatory="alpn,port" key65400="https://x/cap.json"'
    # The same record as the API returns it: keys sorted, all values quoted.
    STORED = '1 chat.example.com mandatory="alpn,port" alpn="mcp" port="443" key65400="https://x/cap.json"'

    PARAMS = {
        "alpn": "mcp",
        "port": "443",
        "mandatory": "alpn,port",
        "key65400": "https://x/cap.json",
    }

    @pytest.mark.parametrize(
        ("a", "b", "equal"),
        [
            (SENT, STORED, True),
            ('1 chat.example.com. alpn="mcp"', "1 CHAT.example.com alpn=mcp", True),
            ('1 . mandatory="port,alpn"', '1 . mandatory="alpn,port"', True),
            ('1 . alpn="mcp,h2"', '1 . alpn="h2,mcp"', False),  # preference order
            ('1 . port="443"', '1 . port="8443"', False),
            ('1 . port="443"', '2 . port="443"', False),
            ('1 a.example.com port="443"', '1 b.example.com port="443"', False),
            ('1 . alpn="mcp"', '1 . alpn="mcp" port="443"', False),
            ("garbage", "garbage", False),
        ],
    )
    def test_same_value(self, a, b, equal):
        assert DNSimpleBackend._same_value("SVCB", a, b) is equal

    @pytest.mark.asyncio
    async def test_republish_of_an_unchanged_record_does_not_write(self):
        backend = _make_backend()
        stored = _record(11, content=self.STORED)
        stored["ttl"] = 300
        mock_client, events = _make_client(pages=[_records_page([stored])])

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target="chat.example.com.",
                params=self.PARAMS,
                ttl=300,
            )

        assert _patches(events) == []
        assert _posts(events) == []
        assert _deletes(events) == []

    @pytest.mark.asyncio
    async def test_equal_second_record_is_kept_and_the_other_deleted(self):
        """The record already equal to the new value stays; nothing is PATCHed to it."""
        backend = _make_backend()
        other = _record(11, content=OLD_MCP_SVCB)
        equal = _record(12, content=self.STORED)
        for r in (other, equal):
            r["ttl"] = 300
        mock_client, events = _make_client(pages=[_records_page([other, equal])])

        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=1,
                target="chat.example.com.",
                params=self.PARAMS,
                ttl=300,
            )

        assert _patches(events) == []
        assert _posts(events) == []
        assert _deletes(events) == [("DELETE", f"{RECORDS_PATH}/11")]


class TestDNSimpleOwnership:
    """The backend replaces only the records that DNS-AID owns at a shared name."""

    A2A = '1 agent.example.com alpn="a2a" port="443"'
    FOREIGN_SVCB = '1 site.example.com alpn="h2" port="443" key65420="a2a"'
    FOREIGN_TXT = '"txtvers=1" "proto=a2a" "path=/a2a"'

    @staticmethod
    async def _svcb(records: list[dict], priority: int = 1, params: dict | None = None, **client):
        backend = _make_backend()
        mock_client, events = _make_client(pages=[_records_page(records)], **client)
        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_svcb_record(
                zone="example.com",
                name="chat",
                priority=priority,
                target="chat.example.com.",
                params={"alpn": "mcp", "port": "443"} if params is None else params,
                ttl=3600,
            )
        return events

    @staticmethod
    async def _txt(records: list[dict], values: list[str]):
        backend = _make_backend()
        mock_client, events = _make_client(pages=[_records_page(records)])
        with patch.object(backend, "_get_client", return_value=mock_client):
            await backend.create_txt_record(
                zone="example.com", name="chat", values=values, ttl=3600
            )
        return events

    @pytest.mark.asyncio
    async def test_svcb_of_other_protocol_and_publisher_do_not_change(self):
        events = await self._svcb(
            [_record(11, content=self.A2A), _record(12, content=self.FOREIGN_SVCB)]
        )

        assert _patches(events) == []
        assert _deletes(events) == []
        assert [p[2]["content"] for p in _posts(events)] == [
            '1 chat.example.com alpn="mcp" port="443"'
        ]

    @pytest.mark.asyncio
    async def test_svcb_of_same_protocol_is_replaced_between_siblings(self):
        events = await self._svcb(
            [
                _record(11, content=self.A2A),
                _record(12, content=OLD_MCP_SVCB),
                _record(13, content=self.FOREIGN_SVCB),
                _record(14, content=OLD_MCP_SVCB),
            ]
        )

        assert [p[1] for p in _patches(events)] == [f"{RECORDS_PATH}/12"]
        assert _posts(events) == []
        assert _deletes(events) == [("DELETE", f"{RECORDS_PATH}/14")]

    @pytest.mark.asyncio
    async def test_svcb_alias_mode_replaces_all_records(self):
        """RFC 9460 section 2.4.2: an AliasMode record is alone in its RRset."""
        events = await self._svcb(
            [_record(11, content=self.A2A), _record(12, content=OLD_MCP_SVCB)],
            priority=0,
            params={},
        )

        assert [p[1] for p in _patches(events)] == [f"{RECORDS_PATH}/11"]
        assert _deletes(events) == [("DELETE", f"{RECORDS_PATH}/12")]

    @pytest.mark.asyncio
    async def test_svcb_that_does_not_parse_does_not_change(self):
        events = await self._svcb([_record(11, content="garbage")])

        assert _patches(events) == []
        assert _deletes(events) == []
        assert len(_posts(events)) == 1

    @pytest.mark.asyncio
    async def test_txt_of_other_publisher_does_not_change(self):
        events = await self._txt(
            [_record(31, rtype="TXT", content=self.FOREIGN_TXT)], ["capabilities=chat"]
        )

        assert _patches(events) == []
        assert _deletes(events) == []
        assert [p[2]["content"] for p in _posts(events)] == ["capabilities=chat"]

    @pytest.mark.asyncio
    async def test_txt_replaces_only_dns_aid_records(self):
        events = await self._txt(
            [
                _record(31, rtype="TXT", content=self.FOREIGN_TXT),
                _record(32, rtype="TXT", content='"capabilities=old"'),
                _record(33, rtype="TXT", content='"version=0.9.0"'),
            ],
            ["capabilities=chat"],
        )

        assert _patches(events) == [
            ("PATCH", f"{RECORDS_PATH}/32", {"content": "capabilities=chat", "ttl": 3600})
        ]
        assert _posts(events) == []
        assert _deletes(events) == [("DELETE", f"{RECORDS_PATH}/33")]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("key", ["agents", "description"])
    async def test_txt_longer_than_255_characters_is_replaced(self, key):
        """The API returns a long value as one quoted string, not as chunks."""
        old = f"{key}={'a' * 300}"
        new = f"{key}={'b' * 300}"
        events = await self._txt(
            [
                _record(11, rtype="TXT", content=self.FOREIGN_TXT),
                _record(12, rtype="TXT", content=f'"{old}"'),
            ],
            [new],
        )

        assert [(p[1], p[2]["content"]) for p in _patches(events)] == [(f"{RECORDS_PATH}/12", new)]
        assert _posts(events) == []
        assert _deletes(events) == []

    @pytest.mark.asyncio
    async def test_long_txt_of_other_publisher_does_not_change(self):
        events = await self._txt(
            [_record(11, rtype="TXT", content=f'"other={"a" * 300}"')], ["version=2.0.0"]
        )

        assert _patches(events) == []
        assert _deletes(events) == []
        assert [p[2]["content"] for p in _posts(events)] == ["version=2.0.0"]

    @pytest.mark.asyncio
    async def test_index_txt_is_replaced(self):
        """The write sets the ``agents`` key, thus it owns the old index value."""
        events = await self._txt(
            [_record(31, rtype="TXT", content='"agents=a:mcp"')], ["agents=a:mcp,b:a2a"]
        )

        assert [p[1] for p in _patches(events)] == [f"{RECORDS_PATH}/31"]
        assert _posts(events) == []
