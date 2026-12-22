"""Descoberta de hosts: quais máquinas estão ligadas, ANTES de testar portas.

POR QUE DESCOBRIR ANTES?
------------------------
Uma rede /24 tem 254 endereços, mas talvez só 10 máquinas ligadas. Sem esta
etapa, testaríamos todas as portas dos 244 endereços vazios, e cada uma só
termina no timeout. Uma pergunta barata ("tem alguém aí?") evita esse trabalho.

COMO SABER SE UMA MÁQUINA ESTÁ VIVA?
------------------------------------
1. **Ping ICMP**: mandamos um "echo request" e a máquina devolve um "echo
   reply". É o comando `ping`. Montar esse pacote exige um socket especial,
   que normalmente só o administrador (root) pode abrir.
2. **"Ping" TCP**: tentamos conectar em algumas portas comuns. O truque: não
   importa se a porta está aberta! Uma porta FECHADA responde RST, e quem
   responde "não" também está vivo. Só o silêncio não prova nada.

Tentamos o ICMP primeiro; quem não respondeu (ou se não temos permissão)
passa pelo TCP. Muitos firewalls bloqueiam só um dos dois.

LIMITE HONESTO: uma máquina que ignora tudo parece desligada. Para esse
caso existe o `-Pn` (pular a descoberta), igual ao Nmap.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import secrets
import select
import socket
import struct
import sys
import time

from .models import HostStatus

# Portas do ping TCP: web, SSH e as duas mais comuns em máquinas Windows.
PING_PORTS = (80, 443, 22, 445, 3389)

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0

# O Windows insiste algumas vezes antes de aceitar um RST como resposta, o que
# leva cerca de 2 s. Com menos tempo que isso, a recusa pareceria silêncio.
WINDOWS_MIN_TIMEOUT = 3.0


# --- ICMP -----------------------------------------------------------------------

def checksum(data: bytes) -> int:
    """Soma de verificação da internet (RFC 1071), usada pelo ICMP.

    Soma o pacote de 16 em 16 bits, devolve o que "transbordou" para o começo
    e inverte os bits. Quem recebe refaz a conta para saber se algo corrompeu.
    """
    if len(data) % 2:
        data += b"\x00"  # precisa ter tamanho par
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_echo_request(ident: int, seq: int, payload: bytes) -> bytes:
    """Monta um ping na mão: tipo, código, checksum, identificador, sequência.

    "!BBHHH" = ordem de bytes da rede, dois campos de 1 byte e três de 2 bytes.
    O checksum cobre o pacote inteiro, então calculamos com ele zerado e
    depois montamos de novo com o valor certo.
    """
    header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0, ident, seq)
    check = checksum(header + payload)
    return struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, check, ident, seq) + payload


def is_our_reply(packet: bytes, payload: bytes) -> bool:
    """O pacote recebido é a resposta do NOSSO ping?

    Um socket cru recebe todo ICMP que chega na máquina, inclusive respostas
    de outros programas. Por isso conferimos o tipo e o nosso payload secreto.
    """
    if packet and packet[0] >> 4 == 4:
        # Veio com o cabeçalho IPv4 na frente: o tamanho dele (em blocos de
        # 4 bytes) está nos 4 bits de baixo do primeiro byte.
        packet = packet[(packet[0] & 0x0F) * 4:]
    return len(packet) >= 8 and packet[0] == ICMP_ECHO_REPLY and packet[8:] == payload


def _open_icmp_socket() -> socket.socket | None:
    """Abre um socket ICMP, ou devolve None se não temos permissão."""
    # RAW exige root/admin. DGRAM é a versão "sem privilégio" que o macOS e
    # algumas distribuições Linux permitem.
    for kind in (socket.SOCK_RAW, socket.SOCK_DGRAM):
        try:
            return socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP)
        except OSError:  # PermissionError também é um OSError
            continue
    return None


def icmp_sweep(hosts: list[str], timeout: float = 1.0) -> dict[str, float] | None:
    """Pinga vários IPv4 de uma vez com um socket só.

    Devolve {host: latência em ms} de quem respondeu, ou None se o sistema
    não deixou abrir um socket ICMP (aí usamos só o ping TCP).
    """
    sock = _open_icmp_socket()
    if sock is None:
        return None

    payload = b"bytescan" + secrets.token_bytes(8)
    ident = os.getpid() & 0xFFFF
    sent: dict[str, float] = {}
    alive: dict[str, float] = {}

    def collect(wait: float) -> bool:
        """Espera até `wait` segundos por UM pacote. False = não veio nada."""
        if not select.select([sock], [], [], wait)[0]:
            return False
        try:
            packet, (source, *_rest) = sock.recvfrom(2048)
        except OSError:
            return True  # erro de um host só; os outros continuam
        if source in sent and source not in alive and is_our_reply(packet, payload):
            alive[source] = round((time.perf_counter() - sent[source]) * 1000, 2)
        return True

    with sock:
        for seq, host in enumerate(hosts):
            sent[host] = time.perf_counter()
            try:
                sock.sendto(build_echo_request(ident, seq & 0xFFFF, payload), (host, 0))
            except OSError:
                del sent[host]  # sem rota até ele
            while collect(0):  # esvazia a fila enquanto envia
                pass
        deadline = time.perf_counter() + timeout
        while len(alive) < len(sent):
            left = deadline - time.perf_counter()
            if left <= 0 or not collect(left):
                break
    return alive


# --- TCP ------------------------------------------------------------------------

async def _knock(host: str, port: int, timeout: float) -> HostStatus | None:
    """Bate em UMA porta. Qualquer resposta, até um "não", prova vida."""
    start = time.perf_counter()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except ConnectionRefusedError:
        reason = f"RST da porta {port}"  # fechada, mas ALGUÉM respondeu
    except (asyncio.TimeoutError, OSError):
        return None  # silêncio ou "host unreachable": não prova nada
    else:
        reason = f"SYN/ACK da porta {port}"
        writer.close()
    latency = round((time.perf_counter() - start) * 1000, 2)
    return HostStatus(host, True, "tcp", reason, latency)


async def tcp_ping(
    host: str, timeout: float = 1.0, ports: tuple[int, ...] = PING_PORTS
) -> HostStatus:
    """Bate em várias portas ao mesmo tempo; a primeira resposta decide."""
    tasks = [asyncio.create_task(_knock(host, p, timeout)) for p in ports]
    try:
        for next_done in asyncio.as_completed(tasks):
            status = await next_done
            if status:
                return status
    finally:
        for t in tasks:  # já sabemos a resposta: cancela o resto
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    return HostStatus(host, False)


# --- juntando tudo -----------------------------------------------------------------

async def discover(
    hosts: list[str],
    timeout: float = 1.0,
    concurrency: int = 300,
    use_icmp: bool = True,
) -> list[HostStatus]:
    """Diz quais hosts estão vivos, na mesma ordem em que foram pedidos."""
    if sys.platform == "win32":
        timeout = max(timeout, WINDOWS_MIN_TIMEOUT)

    found: dict[str, HostStatus] = {}
    for h in hosts:
        if ipaddress.ip_address(h).is_loopback:
            found[h] = HostStatus(h, True, "local", "é a sua própria máquina")

    if use_icmp:
        targets = [h for h in hosts if h not in found and ":" not in h]  # só IPv4
        # icmp_sweep é bloqueante: numa thread separada ela não trava o asyncio.
        replies = await asyncio.to_thread(icmp_sweep, targets, timeout) if targets else None
        for h, latency in (replies or {}).items():
            found[h] = HostStatus(h, True, "icmp", "echo reply (ping)", latency)

    # Quem ficou calado no ICMP ainda tem a chance do TCP. Cada host usa
    # várias conexões, então dividimos o limite de concorrência entre elas.
    pending = iter([h for h in hosts if h not in found])

    async def worker() -> None:
        for host in pending:
            found[host] = await tcp_ping(host, timeout)

    workers = max(1, concurrency // len(PING_PORTS))
    await asyncio.gather(*(worker() for _ in range(min(workers, len(hosts)))))
    return [found[h] for h in hosts]
