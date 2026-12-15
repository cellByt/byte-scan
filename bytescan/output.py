"""Formatos de saída: tabela colorida no terminal e JSON.

Separar "como mostrar" de "como escanear" é uma boa prática: o scanner
não sabe nada de cores, e amanhã podemos adicionar HTML ou CSV sem mexer
no scanner.
"""

from __future__ import annotations

import json

from rich.console import Console
from rich.table import Table

from .models import PortState, ScanReport
from .services import explain

STATE_STYLE = {
    PortState.OPEN: "bold green",
    PortState.CLOSED: "red",
    PortState.FILTERED: "yellow",
}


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
        table.add_column("BANNER", overflow="fold")
        if explain_mode:
            table.add_column("O QUE É", overflow="fold", style="dim")

        for r in visible:
            cells = [
                f"{r.port}/tcp",
                f"[{STATE_STYLE[r.state]}]{r.state.value}[/]",
                r.service,
                r.banner or "",
            ]
            if explain_mode:
                cells.append(explain(r.port) or "")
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
