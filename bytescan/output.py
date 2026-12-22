"""Formatos de saída: tabela colorida no terminal e JSON.

Separar "como mostrar" de "como escanear" é uma boa prática: o scanner
não sabe nada de cores, e amanhã podemos adicionar HTML ou CSV sem mexer
no scanner.
"""

from __future__ import annotations

import json

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .models import HostStatus, PortResult, PortState, ScanReport
from .services import explain, service_name

STATE_STYLE = {
    PortState.OPEN: "bold green",
    PortState.CLOSED: "red",
    PortState.FILTERED: "yellow",
}


METHOD_NOTE = {
    "port": "palpite pela porta",
    "banner": "confirmado pelo banner",
    "tls": "confirmado pelo handshake TLS",
}


def _service_cell(r: PortResult, version_detection: bool) -> str:
    # Como o Nmap: com -sV, um "?" indica que o nome é só um palpite.
    if version_detection and r.state == PortState.OPEN and r.method == "port":
        return f"[dim]{escape(r.service)}?[/]"
    return escape(r.service)


def _banner_cell(r: PortResult) -> str:
    # escape(): o banner vem do ALVO. Sem isso, um servidor malicioso poderia
    # mandar "[red]..." e mexer na formatação do nosso terminal.
    lines = [escape(r.banner or "")]
    if r.tls:
        style = "red" if r.tls.warnings() else "cyan"
        lines.append(f"[{style}]🔒 {escape(r.tls.summary())}[/]")
    return "\n".join(l for l in lines if l)


def explain_text(r: PortResult) -> str:
    """Explicação do --explain em texto puro (usada na tabela e na GUI)."""
    text = explain(r.port, r.service) or ""
    if r.state != PortState.OPEN:
        return text
    note = f"({METHOD_NOTE.get(r.method, r.method)})"
    guess = service_name(r.port)
    if r.method == "banner" and r.service != guess:
        if guess == "unknown":
            note = f"(o banner revelou {r.service}; só pelo número da porta não daria para saber)"
        else:
            note = f"(o banner revelou {r.service}; pela porta o palpite seria {guess})"
    return f"{text} {note}".strip()


def print_hosts(hosts: list[HostStatus], console: Console) -> None:
    """Tabela da descoberta (-sn): quem está vivo e qual foi a evidência."""
    alive = [h for h in hosts if h.alive]
    if alive:
        table = Table(title="Hosts ligados", title_justify="left")
        table.add_column("HOST")
        table.add_column("COMO SABEMOS")
        table.add_column("LATÊNCIA", justify="right")
        for h in alive:
            latency = "" if h.latency_ms is None else f"{h.latency_ms:.2f} ms"
            table.add_row(f"[bold green]{escape(h.host)}[/]", escape(h.reason), latency)
        console.print(table)
    print_discovery_summary(hosts, console)


def print_discovery_summary(hosts: list[HostStatus], console: Console) -> None:
    alive = sum(h.alive for h in hosts)
    silent = len(hosts) - alive
    line = f"[bold]Descoberta:[/] [green]{alive}[/] de {len(hosts)} host(s) ligado(s)"
    if silent:
        line += f" [dim]({silent} sem resposta; se um deles existe mesmo, use -Pn)[/]"
    console.print(line)


def print_table(
    report: ScanReport,
    console: Console,
    show_closed: bool = False,
    explain_mode: bool = False,
) -> None:
    """Mostra o resultado como tabela, um bloco por host."""
    for host in report.targets:
        rows = [r for r in report.results if r.host == host]
        visible = [
            r for r in rows if show_closed or r.state == PortState.OPEN
        ]
        hidden = len(rows) - len(visible)

        table = Table(title=f"Alvo: [bold cyan]{host}[/]", title_justify="left")
        table.add_column("PORTA", justify="right")
        table.add_column("ESTADO")
        table.add_column("SERVIÇO")
        table.add_column("VERSÃO", overflow="fold")
        table.add_column("BANNER", overflow="fold")
        if explain_mode:
            table.add_column("O QUE É", overflow="fold", style="dim")

        for r in visible:
            cells = [
                f"{r.port}/tcp",
                f"[{STATE_STYLE[r.state]}]{r.state.value}[/]",
                _service_cell(r, report.version_detection),
                escape(r.version or ""),
                _banner_cell(r),
            ]
            if explain_mode:
                cells.append(escape(explain_text(r)))
            table.add_row(*cells)

        if visible:
            console.print(table)
        else:
            console.print(f"[bold cyan]{host}[/]: nenhuma porta aberta encontrada.")
        if hidden:
            console.print(f"[dim]  ({hidden} portas fechadas/filtradas ocultas; use --all para ver)[/]")
        console.print()

    total_open = len(report.open_ports())
    console.print(
        f"[bold]Pronto:[/] {len(report.targets)} host(s), "
        f"{report.ports_scanned} porta(s) cada, "
        f"[green]{total_open} aberta(s)[/] em {report.duration_s:.2f}s"
    )


def to_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
