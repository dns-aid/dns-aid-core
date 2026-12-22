# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Keep a conformance run off the network, and say so when it tries.

Two layers. The upper one routes the vector's addresses to loopback servers.
The lower one sits on ``socket.socket`` itself, under every Python HTTP and DNS
library, and only lets traffic through to the bench's own ports.

A client may swallow the exception a blocked call raises, so every attempt is
also recorded, and the bench fails the test when the list is not empty.

Out of reach: extension modules that open sockets themselves, and child
processes. The client uses neither for discovery or invocation.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from collections.abc import Callable, Collection, Mapping
from pathlib import Path
from typing import Any

import dns.name
import dns.resolver
import pytest

from ._dns import Zone

_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
_OTHER_LOOKUPS = ("gethostbyname", "gethostbyname_ex", "gethostbyaddr", "getnameinfo")


def isolate_environment(patch: pytest.MonkeyPatch, trusted_root: Path) -> None:
    """Drop proxies and client settings, and trust only the bench's CA."""
    for variable in list(os.environ):
        if variable.startswith("DNS_AID_") or variable.upper() in _PROXY_VARS:
            patch.delenv(variable)
    patch.delenv("SSL_CERT_DIR", raising=False)
    patch.setenv("SSL_CERT_FILE", str(trusted_root))


def guard_sockets(
    patch: pytest.MonkeyPatch, own_ports: Callable[[], Collection[int]], escapes: list[str]
) -> None:
    """Block and record any IP traffic that is not for one of the bench's ports."""

    def check(sock: socket.socket, address: Any, action: str) -> None:
        if sock.family not in (socket.AF_INET, socket.AF_INET6) or address is None:
            return
        if address[0] == "127.0.0.1" and address[1] in own_ports():
            return
        replying = action.startswith("send") and sock.getsockname()[1] in own_ports()
        if address[0] == "127.0.0.1" and replying:
            return  # the bench's own DNS server
        escapes.append(f"{action} {address[0]}:{address[1]}")
        raise PermissionError(f"blocked by the conformance bench: {action} {address}")

    # Address position per method: connect(addr), sendto(data[, flags], addr),
    # sendmsg(buffers[, ancdata[, flags[, addr]]]).
    positions: dict[str, Callable[[tuple[Any, ...]], Any]] = {
        "connect": lambda args: args[0],
        "connect_ex": lambda args: args[0],
        "sendto": lambda args: args[-1],
        "sendmsg": lambda args: args[3] if len(args) > 3 else None,
    }
    for method, address_of in positions.items():
        real = getattr(socket.socket, method)

        def guarded(
            sock: socket.socket,
            *args: Any,
            _real: Any = real,
            _address_of: Any = address_of,
            _method: str = method,
        ) -> Any:
            check(sock, _address_of(args), _method)
            return _real(sock, *args)

        patch.setattr(socket.socket, method, guarded)


def guard_lookups(
    patch: pytest.MonkeyPatch, zone: Zone, lookups: list[str], escapes: list[str]
) -> None:
    """Resolve names from the vector. Nothing reaches the system resolver."""
    real_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        text = host.decode() if isinstance(host, bytes) else str(host)
        try:
            ipaddress.ip_address(text)
        except ValueError:
            lookups.append(text.lower())
            _, rdatas = zone.lookup(dns.name.from_text(text.lower()), "A")
            if not rdatas:
                raise socket.gaierror(socket.EAI_NONAME, "not in the vector") from None
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", (r.to_text(), int(port or 0)))
                for r in rdatas
            ]
        return real_getaddrinfo(host, port, *args, **kwargs)

    def blocked(name: str) -> Callable[..., Any]:
        def call(*args: Any) -> Any:
            escapes.append(f"{name}{args}")
            raise socket.gaierror(socket.EAI_FAIL, "blocked by the conformance bench")

        return call

    def read_resolv_conf(resolver: Any, source: Any) -> None:
        escapes.append(f"system resolver configured from {source}")
        raise dns.resolver.NoResolverConfiguration("blocked by the conformance bench")

    patch.setattr(socket, "getaddrinfo", getaddrinfo)
    for name in _OTHER_LOOKUPS:
        patch.setattr(socket, name, blocked(name))
    patch.setattr(dns.resolver.BaseResolver, "read_resolv_conf", read_resolv_conf)


def route_connections(
    patch: pytest.MonkeyPatch,
    ports: Mapping[str, int | None],
    own_ports: Callable[[], Collection[int]],
    dialled: list[str],
    escapes: list[str],
) -> None:
    """Send connections for the vector's addresses to their loopback server.

    ``ports`` maps each address in the vector to its server's port, or ``None``
    for one that is declared unreachable. Any other address is an escape.
    """
    real_connect = asyncio.BaseEventLoop.create_connection

    async def create_connection(
        loop: Any, factory: Any, host: Any = None, port: Any = None, **kwargs: Any
    ) -> Any:
        if host == "127.0.0.1" and port in own_ports():
            return await real_connect(loop, factory, host, port, **kwargs)
        address = str(socket.getaddrinfo(host, port)[0][4][0])
        if address not in ports:
            escapes.append(f"connection to {host}:{port}")
            raise ConnectionRefusedError(f"{host}:{port} is not in this vector")
        dialled.append(address)
        target = ports[address]
        if target is None:
            raise ConnectionRefusedError(f"{address} is unreachable in this vector")
        return await real_connect(loop, factory, "127.0.0.1", target, **kwargs)

    patch.setattr(asyncio.BaseEventLoop, "create_connection", create_connection)
