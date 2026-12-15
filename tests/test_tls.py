"""Testes do probe TLS com um servidor HTTPS falso e certificado gerado na hora."""

import asyncio
import ssl
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from bytescan import scanner
from bytescan.tls import parse_certificate, tls_probe


def make_cert(tmp_path, cn="lab.local", days=30):
    """Gera um certificado autoassinado (dias negativos = já expirado)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    start, end = sorted([now - timedelta(days=60), now + timedelta(days=days)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert, cert_file, key_file


async def start_https(tmp_path, days=30):
    _, cert_file, key_file = make_cert(tmp_path, days=days)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_file, key_file)

    async def handle(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\n\r\n")
            await writer.drain()
        except Exception:
            pass
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
    return server, server.sockets[0].getsockname()[1]


def test_parse_certificado_valido(tmp_path):
    cert, _, _ = make_cert(tmp_path, cn="painel.interno", days=30)
    info = parse_certificate(cert.public_bytes(serialization.Encoding.DER))
    assert info.subject == "painel.interno"
    assert info.self_signed is True
    assert info.expired is False
    assert info.san == ["painel.interno"]


def test_parse_certificado_expirado(tmp_path):
    cert, _, _ = make_cert(tmp_path, days=-1)
    info = parse_certificate(cert.public_bytes(serialization.Encoding.DER))
    assert info.expired is True
    assert "certificado EXPIRADO" in info.warnings()


async def test_tls_probe_le_certificado_e_http(tmp_path):
    server, port = await start_https(tmp_path)
    async with server:
        found = await tls_probe("127.0.0.1", port, 2, b"HEAD / HTTP/1.0\r\n\r\n")
    assert found is not None
    info, raw = found
    assert info.subject == "lab.local"
    assert info.version and info.version.startswith("TLS")
    assert raw.startswith(b"HTTP/1.1 200")


async def test_tls_probe_em_porta_sem_tls():
    async def handle(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        assert await tls_probe("127.0.0.1", port, 1) is None


async def test_scan_port_sV_detecta_https(tmp_path, monkeypatch):
    server, port = await start_https(tmp_path, days=-1)
    # finge que a porta aleatória do teste é uma porta HTTPS conhecida
    monkeypatch.setattr(scanner, "TLS_PORTS", {port})
    monkeypatch.setattr(scanner, "HTTPS_PORTS", {port})
    async with server:
        r = await scanner.scan_port("127.0.0.1", port, timeout=1, version=True)
    assert r.service == "https"
    assert r.version == "nginx 1.25.3"
    assert r.method == "banner"
    assert r.tls is not None and r.tls.expired
