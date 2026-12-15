"""Interpretação de alvos (hosts) e portas digitados pelo usuário.

Exemplos aceitos:
    portas: "22"  "22,80,443"  "1-1024"  "22,80,8000-8100"  "-" (todas)
    hosts:  "127.0.0.1"  "scanme.nmap.org"  "192.168.0.0/30" (rede CIDR)
"""

from __future__ import annotations

import ipaddress
import socket

# Portas mais comuns, usadas quando o usuário não passa -p.
# (Lista curta e didática; o Nmap usa estatísticas de milhões de scans.)
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1723, 2049, 2375, 3000, 3306, 3389, 5000, 5432, 5900, 6379,
    6443, 8000, 8080, 8443, 9000, 9200, 11211, 27017,
]

MAX_PORT = 65535
# Limite de segurança para não varrer uma rede gigante sem querer.
MAX_HOSTS = 1024


def parse_ports(spec: str) -> list[int]:
    """Converte um texto como "22,80,1000-1010" numa lista ordenada de portas."""
    spec = spec.strip()
    if spec == "-":
        return list(range(1, MAX_PORT + 1))

    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                raise ValueError(f"intervalo invertido: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))

    for p in ports:
        if not 1 <= p <= MAX_PORT:
            raise ValueError(f"porta fora do intervalo 1-{MAX_PORT}: {p}")
    if not ports:
        raise ValueError("nenhuma porta informada")
    return sorted(ports)


def expand_target(target: str) -> list[str]:
    """Transforma um alvo em lista de endereços IP.

    - Se for uma rede CIDR (ex: 10.0.0.0/30), devolve cada host da rede.
    - Se for um IP, devolve ele mesmo.
    - Se for um nome (ex: scanme.nmap.org), resolve via DNS.
    """
    target = target.strip()
    try:
        if "/" in target:
            net = ipaddress.ip_network(target, strict=False)
            # Checamos o tamanho ANTES de listar: uma /8 tem 16 milhões de IPs.
            if net.num_addresses > MAX_HOSTS + 2:
                raise ValueError(
                    f"rede grande demais ({net.num_addresses} endereços, máx {MAX_HOSTS})"
                )
            return [str(h) for h in net.hosts()] or [str(net.network_address)]
        return [str(ipaddress.ip_address(target))]
    except ValueError as exc:
        if "/" in target or "rede grande" in str(exc):
            raise
    # Não é IP: tenta resolver o nome no DNS (pega o primeiro IPv4).
    try:
        return [socket.gethostbyname(target)]
    except socket.gaierror as exc:
        raise ValueError(f"não consegui resolver o nome '{target}': {exc}") from exc
