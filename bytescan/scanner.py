"""O coração do scanner: o TCP connect scan.

COMO FUNCIONA (resumo; detalhes em docs/CONCEITOS.md)
-----------------------------------------------------
Para saber se uma porta TCP está aberta, tentamos abrir uma conexão com ela,
exatamente como um navegador faz ao abrir um site. Por baixo, o sistema
operacional faz o "three-way handshake":

    nós  --SYN-->      alvo     "quero conversar na porta 80"
    nós  <--SYN/ACK--  alvo     "pode vir"           => porta ABERTA
    nós  --ACK-->      alvo     "combinado"

Se o alvo responder RST em vez de SYN/ACK, a porta está FECHADA.
Se não vier nada até o timeout, a porta está FILTRADA (firewall).

POR QUE ASYNCIO?
----------------
Testar uma porta é 99% *esperar* a rede. Se testássemos uma de cada vez,
1000 portas com timeout de 1s poderiam levar 1000s. Com asyncio, disparamos
centenas de tentativas ao mesmo tempo em UMA thread, e o Python vai
atendendo cada uma quando a resposta chega. Um pool de `concurrency` tarefas limita quantas
rodam juntas, para não estourar o limite de arquivos abertos do sistema
nem inundar a rede (ver docs/adr/0001-arquitetura.md).
"""

from __future__ import annotations

import asyncio
import re
import time
from datetime import datetime, timezone
from typing import Callable

from .models import PortResult, PortState, ScanReport
from .services import service_name
from .signatures import identify
from .tls import HTTPS_PORTS, TLS_PORTS, TlsInfo, tls_probe

# Portas onde o servidor espera o CLIENTE falar primeiro (HTTP).
# Nelas mandamos um pedido simples para provocar uma resposta.
HTTP_LIKE_PORTS = {80, 3000, 5000, 8000, 8080, 8888, 9000, 9200}
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
READ_SIZE = 2048


def _clean_banner(raw: bytes | None, limit: int = 120) -> str | None:
    """Deixa o banner legível: decodifica, pega a 1ª linha, corta tamanho.

    Caracteres de controle (bytes binários, como no MySQL) são removidos
    para não bagunçar o terminal.
    """
    if not raw:
        return None
    if b"\x00" in raw[:64]:
        # Protocolo binário (ex.: MySQL): mostramos só os trechos legíveis.
        runs = re.findall(rb"[\x20-\x7e]{4,}", raw)
        text = " ".join(r.decode("ascii") for r in runs)
        return f"[binário] {text}"[:limit] if text else "[binário]"
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    first_line = text.splitlines()[0]
    printable = "".join(ch for ch in first_line if ch.isprintable()).strip()
    return printable[:limit] or None


async def _read(reader: asyncio.StreamReader, timeout: float) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(READ_SIZE), timeout=timeout)
    except (asyncio.TimeoutError, ConnectionError, OSError):
        return b""


async def _send(writer: asyncio.StreamWriter, data: bytes) -> bool:
    try:
        writer.write(data)
        await writer.drain()
        return True
    except (ConnectionError, OSError):
        return False


async def grab_banner(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    port: int,
    timeout: float,
    active: bool = False,
) -> bytes:
    """Tenta ler a "apresentação" do serviço (o banner), em bytes crus.

    Muitos serviços (SSH, FTP, SMTP) se apresentam sozinhos assim que você
    conecta, ex: "SSH-2.0-OpenSSH_9.6". Outros (HTTP) ficam calados até você
    falar algo, então para esses mandamos um pedido HEAD.

    Com `active=True` (opção -sV), se o serviço ficar calado numa porta
    qualquer, mandamos o HEAD mesmo assim: é como o Nmap descobre um site
    rodando na porta 31337. Isso é um "probe".
    """
    if port in HTTP_LIKE_PORTS:
        if not await _send(writer, HTTP_PROBE):
            return b""
        return await _read(reader, timeout)

    data = await _read(reader, timeout)  # espera passiva ("NULL probe")
    if not data and active and not reader.at_eof():
        if await _send(writer, HTTP_PROBE):
            data = await _read(reader, timeout)
    return data


async def _close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        await writer.wait_closed()
    except (ConnectionError, OSError):
        pass


async def _plain_grab(host: str, port: int, timeout: float, active: bool) -> bytes:
    """Abre uma conexão nova só para ler o banner (usado quando o TLS falha)."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except (asyncio.TimeoutError, OSError):
        return b""
    try:
        return await grab_banner(reader, writer, port, timeout, active)
    finally:
        await _close(writer)


def _guess(host: str, port: int, state: PortState) -> PortResult:
    return PortResult(host, port, state, service_name(port))


async def scan_port(
    host: str,
    port: int,
    timeout: float = 1.0,
    banner: bool = True,
    banner_timeout: float = 1.5,
    version: bool = False,
) -> PortResult:
    """Testa UMA porta e devolve o resultado.

    `version=True` liga a detecção de versão (-sV): probes ativos e
    handshake TLS nas portas que costumam usar TLS.
    """
    start = time.perf_counter()
    try:
        # open_connection faz o three-way handshake completo pra gente.
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except asyncio.TimeoutError:
        return _guess(host, port, PortState.FILTERED)
    except ConnectionRefusedError:
        # O alvo respondeu RST: está vivo, mas ninguém escuta nessa porta.
        return _guess(host, port, PortState.CLOSED)
    except OSError:
        # Ex.: "host unreachable". Tratamos como filtrada.
        return _guess(host, port, PortState.FILTERED)

    latency = (time.perf_counter() - start) * 1000
    result = _guess(host, port, PortState.OPEN)
    result.latency_ms = round(latency, 2)
    if not banner:
        await _close(writer)
        return result

    raw = b""
    tls: TlsInfo | None = None
    if version and port in TLS_PORTS:
        # A conexão em texto puro não serve: o servidor espera um "ClientHello"
        # TLS. Fechamos e abrimos outra, agora com TLS.
        await _close(writer)
        probe = HTTP_PROBE if port in HTTPS_PORTS else None
        found = await tls_probe(host, port, banner_timeout, probe)
        if found:
            tls, raw = found
        else:
            raw = await _plain_grab(host, port, banner_timeout, active=True)
    else:
        try:
            raw = await grab_banner(reader, writer, port, banner_timeout, active=version)
        finally:
            await _close(writer)

    return apply_detection(result, raw, tls)


def apply_detection(result: PortResult, raw: bytes, tls: TlsInfo | None) -> PortResult:
    """Usa o banner (e o TLS) para corrigir o palpite feito pela porta."""
    result.banner = _clean_banner(raw)
    result.tls = tls
    match = identify(raw)
    if match:
        result.service = match.service
        result.version = match.label() or None
        result.method = "banner"
    elif tls:
        result.method = "tls"
        if result.service == "unknown":
            result.service = "ssl/unknown"
    if tls and result.service == "http":
        result.service = "https"  # HTTP por dentro do TLS
    return result


async def scan(
    hosts: list[str],
    ports: list[int],
    concurrency: int = 300,
    timeout: float = 1.0,
    banner: bool = True,
    on_result: Callable[[PortResult], None] | None = None,
    version: bool = False,
) -> ScanReport:
    """Escaneia todas as combinações host x porta, em paralelo.

    `on_result` é chamado a cada porta terminada (usamos para a barra de
    progresso na CLI).
    """
    report = ScanReport(
        targets=hosts,
        ports_scanned=len(ports),
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        version_detection=version,
    )
    if concurrency < 1:
        raise ValueError("concurrency precisa ser pelo menos 1")

    # Um "pool" de trabalhadores: `concurrency` tarefas que vão puxando o
    # próximo par (host, porta) de um gerador compartilhado. Antes criávamos
    # UMA tarefa por par de uma vez só; com 1024 hosts x 65535 portas isso
    # seriam 67 milhões de objetos na memória antes do primeiro pacote sair.
    pairs = ((h, p) for h in hosts for p in ports)
    results: list[PortResult] = []

    async def worker() -> None:
        for host, port in pairs:  # seguro: asyncio roda tudo numa thread só
            result = await scan_port(host, port, timeout, banner, version=version)
            results.append(result)
            if on_result:
                on_result(result)

    t0 = time.perf_counter()
    total = len(hosts) * len(ports)
    workers = [asyncio.create_task(worker()) for _ in range(min(concurrency, total))]
    try:
        await asyncio.gather(*workers)
    finally:
        for w in workers:  # se um falhar (ex.: navegador fechou), para os outros
            w.cancel()
    report.duration_s = time.perf_counter() - t0
    order = {h: i for i, h in enumerate(hosts)}
    report.results = sorted(results, key=lambda r: (order[r.host], r.port))
    return report
