"""Interface de linha de comando (o que você digita no terminal).

Exemplos:
    python -m bytescan 127.0.0.1
    python -m bytescan scanme.nmap.org -p 22,80,443 --explain
    python -m bytescan 127.0.0.1 -p 1-1024 --json resultado.json
    python -m bytescan 127.0.0.1 -p 22,443,2222 -sV
    python -m bytescan --gui            # abre a interface gráfica no navegador
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from rich.console import Console
from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn

from . import __version__
from .output import print_table, to_json
from .scanner import scan
from .targets import TOP_PORTS, expand_target, parse_ports

# Limites de sanidade (os mesmos da GUI).
MAX_CONCURRENCY = 5000
MAX_TIMEOUT = 30.0

BANNER = r"""[bold magenta]
  _           _
 | |__  _   _| |_ ___   ___  ___ __ _ _ __
 | '_ \| | | | __/ _ \ / __|/ __/ _` | '_ \
 | |_) | |_| | ||  __/ \__ \ (_| (_| | | | |
 |_.__/ \__, |\__\___| |___/\___\__,_|_| |_|
        |___/[/]  [dim]v{version} - use apenas em alvos autorizados[/]
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bytescan",
        description="Scanner de portas TCP estilo Nmap, feito para aprender redes.",
        epilog="Só escaneie sistemas seus ou com permissão (ex: 127.0.0.1, scanme.nmap.org).",
    )
    p.add_argument("targets", nargs="*", help="IP, nome ou rede CIDR (ex: 127.0.0.1 scanme.nmap.org 10.0.0.0/30)")
    p.add_argument("-p", "--ports", help="portas: 22 | 22,80 | 1-1024 | - (todas). Padrão: portas mais comuns")
    p.add_argument("-c", "--concurrency", type=int, default=300, help="conexões simultâneas (padrão 300)")
    p.add_argument("-t", "--timeout", type=float, default=1.0, help="segundos de espera por porta (padrão 1.0)")
    p.add_argument(
        "-sV", "--service-version", dest="version", action="store_true",
        help="detecção de versão: probes ativos e handshake TLS (mais lento, mais preciso)",
    )
    p.add_argument("--no-banner", action="store_true", help="não tentar ler o banner dos serviços")
    p.add_argument("-a", "--all", action="store_true", help="mostrar também portas fechadas/filtradas")
    p.add_argument("-e", "--explain", action="store_true", help="modo aprendizado: explica cada serviço encontrado")
    p.add_argument("--json", metavar="ARQUIVO", help="salvar resultado em JSON ('-' para imprimir na tela)")
    g = p.add_argument_group("interface gráfica")
    g.add_argument("--gui", action="store_true", help="abre a interface gráfica no navegador (servidor local)")
    g.add_argument("--gui-port", type=int, default=8765, metavar="PORTA", help="porta local da GUI (padrão 8765; 0 = qualquer livre)")
    g.add_argument("--no-browser", action="store_true", help="não abrir o navegador sozinho (só mostra o link)")
    p.add_argument("-V", "--version", action="version", version=f"bytescan {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console(stderr=args.json == "-")

    # Validação antes de qualquer coisa: "-c 0" travava o scan para sempre.
    if not 1 <= args.concurrency <= MAX_CONCURRENCY:
        parser.error(f"--concurrency deve ficar entre 1 e {MAX_CONCURRENCY}")
    if not 0 < args.timeout <= MAX_TIMEOUT:
        parser.error(f"--timeout deve ser maior que 0 e no máximo {MAX_TIMEOUT:g} s")
    if not 0 <= args.gui_port <= 65535:
        parser.error("--gui-port deve ficar entre 0 e 65535")

    if args.gui:
        from .gui import run_gui  # import só quando precisa

        return run_gui(port=args.gui_port, open_browser=not args.no_browser, console=console)
    if not args.targets:
        parser.error("informe pelo menos um alvo (ou use --gui)")

    try:
        ports = parse_ports(args.ports) if args.ports else TOP_PORTS
        hosts: list[str] = []
        for t in args.targets:
            for h in expand_target(t):
                if h not in hosts:
                    hosts.append(h)
    except ValueError as exc:
        console.print(f"[red]Erro:[/] {exc}")
        return 2

    console.print(BANNER.format(version=__version__))
    console.print(f"Escaneando [cyan]{len(hosts)}[/] host(s) x [cyan]{len(ports)}[/] porta(s)...\n")

    total = len(hosts) * len(ports)
    with Progress(
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("scan", total=total)
        try:
            report = asyncio.run(
                scan(
                    hosts,
                    ports,
                    concurrency=args.concurrency,
                    timeout=args.timeout,
                    banner=not args.no_banner or args.version,
                    version=args.version,
                    on_result=lambda _r: progress.advance(task),
                )
            )
        except KeyboardInterrupt:
            console.print("[yellow]Interrompido pelo usuário.[/]")
            return 130

    print_table(report, console, show_closed=args.all, explain_mode=args.explain)

    if args.json == "-":
        print(to_json(report))
    elif args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(report))
        console.print(f"[dim]JSON salvo em {args.json}[/]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
