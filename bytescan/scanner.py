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
atendendo cada uma quando a resposta chega. Um `Semaphore` limita quantas
rodam juntas, para não estourar o limite de arquivos abertos do sistema
nem inundar a rede (ver docs/adr/0001-arquitetura.md).
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Callable

from .models import PortResult, PortState, ScanReport
from .services import service_name

# Portas onde o servidor espera o CLIENTE falar primeiro (HTTP).
# Nelas mandamos um pedido simples para provocar uma resposta.
HTTP_LIKE_PORTS = {80, 3000, 5000, 8000, 8080, 8888, 9000, 9200}
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"


def _clean_banner(raw: bytes, limit: int = 120) -> str | None:
    """Deixa o banner legível: decodifica, pega a 1ª linha, corta tamanho."""
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    first_line = text.splitlines()[0].strip()
    return first_line[:limit]


async def grab_banner(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    port: int,
    timeout: float,
) -> str | None:
    """Tenta ler a "apresentação" do serviço (o banner).

    Muitos serviços (SSH, FTP, SMTP) se apresentam sozinhos assim que você
    conecta, ex: "SSH-2.0-OpenSSH_9.6". Outros (HTTP) ficam calados até você
    falar algo, então para esses mandamos um pedido HEAD.
    """
    try:
        if port in HTTP_LIKE_PORTS:
            writer.write(HTTP_PROBE)
            await writer.drain()
        data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        return _clean_banner(data)
    except (asyncio.TimeoutError, ConnectionError, OSError):
        return None


async def scan_port(
    host: str,
    port: int,
    timeout: float = 1.0,
    banner: bool = True,
    banner_timeout: float = 1.5,
) -> PortResult:
    """Testa UMA porta e devolve o resultado."""
    start = time.perf_counter()
    try:
        # open_connection faz o three-way handshake completo pra gente.
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except asyncio.TimeoutError:
        return PortResult(host, port, PortState.FILTERED, service_name(port))
    except ConnectionRefusedError:
        # O alvo respondeu RST: está vivo, mas ninguém escuta nessa porta.
        return PortResult(host, port, PortState.CLOSED, service_name(port))
    except OSError:
        # Ex.: "host unreachable". Tratamos como filtrada.
        return PortResult(host, port, PortState.FILTERED, service_name(port))

    latency = (time.perf_counter() - start) * 1000
    text = None
    try:
        if banner:
            text = await grab_banner(reader, writer, port, banner_timeout)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass

    return PortResult(
        host, port, PortState.OPEN, service_name(port), text, round(latency, 2)
    )


async def scan(
    hosts: list[str],
    ports: list[int],
    concurrency: int = 300,
    timeout: float = 1.0,
    banner: bool = True,
    on_result: Callable[[PortResult], None] | None = None,
) -> ScanReport:
    """Escaneia todas as combinações host x porta, em paralelo.

    `on_result` é chamado a cada porta terminada (usamos para a barra de
    progresso na CLI).
    """
    report = ScanReport(
        targets=hosts,
        ports_scanned=len(ports),
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    sem = asyncio.Semaphore(concurrency)

    async def worker(host: str, port: int) -> PortResult:
        async with sem:  # no máximo `concurrency` conexões ao mesmo tempo
            result = await scan_port(host, port, timeout, banner)
        if on_result:
            on_result(result)
        return result

    t0 = time.perf_counter()
    tasks = [worker(h, p) for h in hosts for p in ports]
    results = await asyncio.gather(*tasks)
    report.duration_s = time.perf_counter() - t0
    report.results = sorted(results, key=lambda r: (r.host, r.port))
    return report
