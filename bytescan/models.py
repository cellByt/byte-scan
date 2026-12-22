"""Estruturas de dados do scanner.

Usamos `dataclasses` porque elas deixam claro QUAIS informações cada
resultado carrega, sem precisar escrever __init__ na mão.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum

from .tls import TlsInfo


class PortState(str, Enum):
    """Os estados possíveis de uma porta (os mesmos nomes que o Nmap usa).

    - OPEN:     alguém respondeu e aceitou a conexão (handshake completo).
    - CLOSED:   o host respondeu com RST: "não tem ninguém escutando aqui".
    - FILTERED: não veio resposta nenhuma (timeout). Normalmente um firewall
                descartou o pacote em silêncio.
    """

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass
class PortResult:
    """Resultado do teste de UMA porta em UM host."""

    host: str
    port: int
    state: PortState
    service: str = "unknown"      # nome do serviço
    banner: str | None = None     # texto que o serviço mandou, se mandou
    latency_ms: float | None = None
    version: str | None = None    # produto e versão, ex: "OpenSSH 9.6p1"
    # Como chegamos no nome do serviço:
    #   "port"   = palpite pelo número da porta (pode estar errado)
    #   "banner" = uma assinatura casou com o que o serviço respondeu
    method: str = "port"
    tls: TlsInfo | None = None    # dados do certificado, se a porta fala TLS

    def to_dict(self) -> dict:
        data = asdict(self)
        data["state"] = self.state.value
        return data


@dataclass
class HostStatus:
    """Resposta da descoberta (Etapa 3): este host está ligado?"""

    host: str
    alive: bool
    method: str = "none"          # "icmp", "tcp", "local" ou "none" (ninguém respondeu)
    reason: str = "sem resposta"  # a evidência, ex: "RST da porta 443"
    latency_ms: float | None = None


@dataclass
class ScanReport:
    """Resultado completo de um scan (vários hosts e portas)."""

    targets: list[str]
    ports_scanned: int
    started_at: str
    duration_s: float = 0.0
    version_detection: bool = False  # o scan rodou com -sV?
    results: list[PortResult] = field(default_factory=list)
    # Etapa 3: quem respondeu à descoberta (vazio se ela foi pulada com -Pn).
    discovery: list[HostStatus] = field(default_factory=list)

    def open_ports(self) -> list[PortResult]:
        return [r for r in self.results if r.state == PortState.OPEN]

    def to_dict(self) -> dict:
        return {
            "targets": self.targets,
            "ports_scanned": self.ports_scanned,
            "started_at": self.started_at,
            "duration_s": round(self.duration_s, 3),
            "version_detection": self.version_detection,
            "discovery": [asdict(h) for h in self.discovery],
            "results": [r.to_dict() for r in self.results],
        }
