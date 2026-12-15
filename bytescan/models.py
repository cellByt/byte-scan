"""Estruturas de dados do scanner.

Usamos `dataclasses` porque elas deixam claro QUAIS informações cada
resultado carrega, sem precisar escrever __init__ na mão.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum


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
    service: str = "unknown"      # nome provável do serviço (pela porta)
    banner: str | None = None     # texto que o serviço mandou, se mandou
    latency_ms: float | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["state"] = self.state.value
        return data


@dataclass
class ScanReport:
    """Resultado completo de um scan (vários hosts e portas)."""

    targets: list[str]
    ports_scanned: int
    started_at: str
    duration_s: float = 0.0
    results: list[PortResult] = field(default_factory=list)

    def open_ports(self) -> list[PortResult]:
        return [r for r in self.results if r.state == PortState.OPEN]

    def to_dict(self) -> dict:
        return {
            "targets": self.targets,
            "ports_scanned": self.ports_scanned,
            "started_at": self.started_at,
            "duration_s": round(self.duration_s, 3),
            "results": [r.to_dict() for r in self.results],
        }
