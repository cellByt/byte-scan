"""Testes do scanner usando servidores falsos no próprio computador.

Nada sai para a internet: subimos servidores TCP em 127.0.0.1 e
escaneamos eles mesmos.
"""

import asyncio
import socket

from bytescan.models import PortState
from bytescan.scanner import scan, scan_port


def free_port() -> int:
    """Pede ao sistema uma porta livre (e fecha logo em seguida)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def start_server(banner: bytes | None):
    async def handle(reader, writer):
        if banner:
            writer.write(banner)
            await writer.drain()
        await asyncio.sleep(0.2)
        writer.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0)


async def test_porta_aberta_com_banner():
    server = await start_server(b"SSH-2.0-Teste_1.0\r\n")
    port = server.sockets[0].getsockname()[1]
    async with server:
        r = await scan_port("127.0.0.1", port, timeout=1)
    assert r.state == PortState.OPEN
    assert r.banner == "SSH-2.0-Teste_1.0"
    assert r.latency_ms is not None


async def test_porta_aberta_sem_banner():
    server = await start_server(None)
    port = server.sockets[0].getsockname()[1]
    async with server:
        r = await scan_port("127.0.0.1", port, timeout=1, banner_timeout=0.3)
    assert r.state == PortState.OPEN
    assert r.banner is None


async def test_porta_fechada():
    r = await scan_port("127.0.0.1", free_port(), timeout=1)
    assert r.state == PortState.CLOSED


async def test_scan_varias_portas():
    server = await start_server(b"220 FTP pronto\r\n")
    aberta = server.sockets[0].getsockname()[1]
    fechada = free_port()
    async with server:
        report = await scan(["127.0.0.1"], [aberta, fechada], timeout=1)
    estados = {r.port: r.state for r in report.results}
    assert estados[aberta] == PortState.OPEN
    assert estados[fechada] == PortState.CLOSED
    assert [r.port for r in report.open_ports()] == [aberta]


async def test_ssh_em_porta_nao_padrao_e_reconhecido():
    # O caso clássico: SSH numa porta aleatória (como a 2222).
    server = await start_server(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
    port = server.sockets[0].getsockname()[1]
    async with server:
        r = await scan_port("127.0.0.1", port, timeout=1)
    assert r.service == "ssh"
    assert r.version == "OpenSSH 9.6p1"
    assert r.method == "banner"


async def test_sem_banner_fica_o_palpite_da_porta():
    server = await start_server(None)
    port = server.sockets[0].getsockname()[1]
    async with server:
        r = await scan_port("127.0.0.1", port, timeout=1, banner_timeout=0.3)
    assert r.method == "port"
    assert r.version is None


async def test_sV_manda_probe_http_em_porta_calada():
    """Um site numa porta estranha só responde se a gente falar primeiro."""

    async def handle(reader, writer):
        try:
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
            writer.write(b"HTTP/1.0 200 OK\r\nServer: Werkzeug/3.0.1 Python/3.12\r\n\r\n")
            await writer.drain()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        sem_sv = await scan_port("127.0.0.1", port, timeout=1, banner_timeout=0.3)
        com_sv = await scan_port("127.0.0.1", port, timeout=1, banner_timeout=0.3, version=True)
    assert sem_sv.method == "port"
    assert com_sv.service == "http"
    assert com_sv.version == "Werkzeug/3.0.1 Python/3.12"


def test_banner_binario_fica_legivel():
    from bytescan.scanner import _clean_banner

    raw = b"J\x00\x00\x00\x0a8.0.36\x00\x08\x00\x00\x00abcdefgh\x00"
    assert _clean_banner(raw) == "[binário] 8.0.36 abcdefgh"


async def test_scan_usa_no_maximo_concurrency_conexoes(monkeypatch):
    """O pool nunca passa de `concurrency` tarefas ao mesmo tempo."""
    from bytescan import scanner
    from bytescan.models import PortResult

    ativos = maximo = 0

    async def falso(host, port, *a, **kw):
        nonlocal ativos, maximo
        ativos += 1
        maximo = max(maximo, ativos)
        await asyncio.sleep(0.001)
        ativos -= 1
        return PortResult(host, port, PortState.CLOSED)

    monkeypatch.setattr(scanner, "scan_port", falso)
    vistos = []
    report = await scanner.scan(["10.0.0.2", "10.0.0.1"], list(range(1, 501)), concurrency=7,
                                on_result=vistos.append)
    assert maximo == 7
    assert len(report.results) == len(vistos) == 1000
    # mantém a ordem dos hosts como o usuário digitou, e portas em ordem
    assert report.results[0].host == "10.0.0.2" and report.results[0].port == 1
    assert report.results[-1].host == "10.0.0.1" and report.results[-1].port == 500


async def test_scan_concurrency_zero_e_erro():
    import pytest

    with pytest.raises(ValueError):
        await scan(["127.0.0.1"], [1], concurrency=0)
