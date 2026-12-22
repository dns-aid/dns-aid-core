# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Loopback HTTPS servers with a private CA, for the TLS identity vectors.

Certificates are real and the handshakes are real: the client under test
builds its own default TLS context and trusts the test CA only through
``SSL_CERT_FILE``. Nothing about certificate or hostname checking is patched.
"""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import ssl
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# Fixed and wide, so no result depends on the wall clock.
_NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
_NOT_AFTER = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)


class CertificateAuthority:
    """A throwaway root that issues server certificates for exact DNS names."""

    def __init__(self, directory: Path, label: str) -> None:
        self._directory = directory
        self._label = label
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{label} test root")])
        self._issued: dict[tuple[str, ...], Path] = {}
        usage = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        )
        certificate = (
            self._builder(self._name, self._key)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(usage, critical=True)
            .sign(self._key, hashes.SHA256())
        )
        self.path = directory / f"{label}-root.pem"
        self.path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    def _builder(
        self, subject: x509.Name, key: ec.EllipticCurvePrivateKey
    ) -> x509.CertificateBuilder:
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_NOT_BEFORE)
            .not_valid_after(_NOT_AFTER)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()),
                critical=False,
            )
        )

    def issue(self, names: Sequence[str], address: str | None = None) -> Path:
        """PEM file (key and certificate) valid for exactly ``names``."""
        cache_key = (*names, address or "")
        if cache_key in self._issued:
            return self._issued[cache_key]
        key = ec.generate_private_key(ec.SECP256R1())
        alt_names: list[x509.GeneralName] = [x509.DNSName(n) for n in names]
        if address is not None:
            alt_names.append(x509.IPAddress(ipaddress.ip_address(address)))
        certificate = (
            self._builder(x509.Name([]), key)
            .add_extension(x509.SubjectAlternativeName(alt_names), critical=True)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(self._key, hashes.SHA256())
        )
        path = self._directory / f"{self._label}-{len(self._issued)}.pem"
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            + certificate.public_bytes(serialization.Encoding.PEM)
        )
        self._issued[cache_key] = path
        return path


@dataclass(frozen=True)
class Request:
    """One HTTP request that got through a completed TLS handshake."""

    sni: str | None
    host: str | None
    method: str
    path: str


@dataclass
class HttpsServer:
    """One host from a vector: certificates chosen by SNI, static documents.

    The first certificate is the default, as on a real multi-tenant edge; a
    later one is served when the client's SNI is among its names. ``agent``
    makes POST answer with a JSON-RPC result.

    ``client_hellos`` holds the SNI of every ClientHello, ``None`` when the
    client sent none. It is filled before the certificate goes out, so it
    includes handshakes the client then aborts. ``requests`` only has what
    arrived after a completed handshake.

    The server speaks HTTP/1.1 only, and says so in ALPN. A client that sends
    HTTP/2 anyway is recorded in ``errors``.
    """

    certificates: Sequence[tuple[tuple[str, ...], Path]]
    documents: Mapping[str, str] = field(default_factory=dict)
    agent: bool = False
    respond: Callable[[bytes], bytes | None] | None = None
    requests: list[Request] = field(default_factory=list)
    client_hellos: list[str | None] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    port: int = 0
    _server: asyncio.Server | None = None
    _open: set[asyncio.StreamWriter] = field(default_factory=set)

    async def start(self) -> None:
        """Listen on an ephemeral loopback port."""
        contexts: list[tuple[tuple[str, ...], ssl.SSLContext]] = []
        for names, pem in self.certificates:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(pem)
            context.set_alpn_protocols(["http/1.1"])
            contexts.append((names, context))
        default = contexts[0][1]

        def choose(sock: ssl.SSLObject, sni: str | None, _: ssl.SSLContext) -> None:
            self.client_hellos.append(sni)
            sock.sni_seen = sni  # type: ignore[attr-defined]
            for names, context in contexts:
                if sni in names:
                    sock.context = context
                    return

        default.sni_callback = choose  # type: ignore[assignment]
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0, ssl=default)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        """Stop listening and drop connections that are still open."""
        if self._server is not None:
            self._server.close()
        for writer in list(self._open):
            writer.close()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._open.add(writer)
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
            method, path, version = head.split("\r\n", 1)[0].split(" ", 2)
            if version != "HTTP/1.1":
                self.errors.append(f"{version} is not supported by the bench")
                return
            headers = {
                name.lower(): value.strip()
                for name, _, value in (line.partition(":") for line in head.split("\r\n")[1:])
            }
            body = await reader.readexactly(int(headers.get("content-length", 0)))
            sni = getattr(writer.get_extra_info("ssl_object"), "sni_seen", None)
            self.requests.append(Request(sni, headers.get("host"), method, path))
            reply = self._reply(method, path, body)
            if reply is None:
                await reader.read()  # say nothing until the client gives up
                return
            writer.write(reply)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass  # the client refused the certificate or went away
        finally:
            self._open.discard(writer)
            writer.close()

    def _reply(self, method: str, path: str, body: bytes) -> bytes | None:
        status, kind, payload = "404 Not Found", "application/json", b"{}"
        if self.respond is not None:
            answer = self.respond(body)
            if answer is None:
                return None
            status, kind, payload = "200 OK", "application/dns-message", answer
        elif method == "GET" and path in self.documents:
            status, payload = "200 OK", self.documents[path].encode()
        elif method == "POST" and self.agent:
            status, payload = "200 OK", b'{"jsonrpc": "2.0", "id": "1", "result": {"ok": true}}'
        head = (
            f"HTTP/1.1 {status}\r\nContent-Type: {kind}\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
        )
        return head.encode() + payload
