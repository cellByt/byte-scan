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
