"""GUI do ByteScan: um servidor web local + uma página no navegador.

POR QUE UMA INTERFACE WEB LOCAL (e não Tkinter, Qt...)?
--------------------------------------------------------
- Zero dependências novas: só a biblioteca padrão (`http.server`).
- Funciona igual no Windows, Linux e macOS, e fica bonita com HTML/CSS.
- É o mesmo modelo do Jupyter, do Burp Collaborator e de vários painéis
  de segurança: um programa local que abre `http://127.0.0.1:PORTA`.
Detalhes e alternativas em docs/adr/0003-gui.md.

COMO OS RESULTADOS CHEGAM "AO VIVO"?
------------------------------------
Com **Server-Sent Events (SSE)**: o navegador abre UMA conexão HTTP e o
servidor vai escrevendo linhas `event: ...` / `data: {...}` conforme cada
porta termina. É mais simples que WebSocket e só precisa ir num sentido.

SEGURANÇA DE UM SERVIDOR LOCAL
------------------------------
"Só escuta em 127.0.0.1" NÃO basta. Qualquer site que você abrir no
navegador pode tentar chamar http://127.0.0.1:8765/api/scan e usar o SEU
computador para escanear terceiros. Por isso:

1. **Token secreto** gerado a cada execução, exigido em toda chamada da API
   (igual ao `?token=` do Jupyter). Um site externo não tem como adivinhar.
2. **Checagem do cabeçalho Host**: bloqueia o ataque de *DNS rebinding*
   (um domínio malicioso que passa a apontar para 127.0.0.1).
3. A página usa `textContent`, nunca `innerHTML`, para mostrar banners:
   eles vêm do ALVO e poderiam conter `<script>`.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets
import threading
import webbrowser
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from urllib.parse import parse_qs, urlparse

from .. import __version__
from ..discovery import discover
from ..models import HostStatus, PortResult, ScanReport
from ..output import explain_text
from ..scanner import scan
from ..targets import TOP_PORTS, expand_target, parse_ports

MAX_CONCURRENCY = 1000
MAX_TIMEOUT = 10.0
# on = descobre e escaneia os vivos; only = só descobre (-sn); off = pula (-Pn)
DISCOVERY_MODES = {"on", "only", "off"}


def result_payload(r: PortResult) -> dict:
    """PortResult -> dict para a página, já com a explicação do --explain."""
    data = r.to_dict()
    data["explain"] = explain_text(r)
    data["tls_warnings"] = r.tls.warnings() if r.tls else []
    return data


def _param(qs: dict[str, list[str]], name: str, default: str = "") -> str:
    return qs.get(name, [default])[0].strip()


def build_job(qs: dict[str, list[str]]) -> dict:
    """Valida os parâmetros vindos do formulário. Levanta ValueError."""
    raw_targets = _param(qs, "targets").replace(",", " ").split()
    if not raw_targets:
        raise ValueError("informe pelo menos um alvo")
    hosts: list[str] = []
    for t in raw_targets:
        for h in expand_target(t):
            if h not in hosts:
                hosts.append(h)
    ports_spec = _param(qs, "ports")
    ports = parse_ports(ports_spec) if ports_spec else TOP_PORTS
    try:
        concurrency = int(_param(qs, "concurrency", "300"))
        timeout = float(_param(qs, "timeout", "1.0"))
    except ValueError as exc:
        raise ValueError("concorrência e timeout precisam ser números") from exc
    if not 1 <= concurrency <= MAX_CONCURRENCY:
        raise ValueError(f"concorrência deve ficar entre 1 e {MAX_CONCURRENCY}")
    if not 0.1 <= timeout <= MAX_TIMEOUT:
        raise ValueError(f"timeout deve ficar entre 0.1 e {MAX_TIMEOUT} s")
    discovery = _param(qs, "discovery", "on")
    if discovery not in DISCOVERY_MODES:
        raise ValueError("modo de descoberta inválido")
    version = _param(qs, "sv") in {"1", "true", "on"}
    return {
        "hosts": hosts,
        "ports": ports,
        "concurrency": concurrency,
        "timeout": timeout,
        "version": version,
        "discovery": discovery,
        "banner": version or _param(qs, "banner", "1") in {"1", "true", "on"},
    }


# Fontes servidas localmente (a CSP proíbe buscar nada fora deste servidor).
FONTS = {
    "/fonts/chivo.woff2": "fonts/chivo.woff2",
    "/fonts/chivo-mono.woff2": "fonts/chivo-mono.woff2",
}


class ClientGone(Exception):
    """O navegador fechou a conexão (usuário clicou em Parar ou fechou a aba)."""


class Handler(BaseHTTPRequestHandler):
    server: "GuiServer"
    protocol_version = "HTTP/1.1"
    server_version = f"ByteScanGUI/{__version__}"

    # --- utilidades --------------------------------------------------------

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        if self.server.verbose:
            super().log_message(format, *args)

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data: dict) -> None:
        self._send(status, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _host_ok(self) -> bool:
        """Defesa contra DNS rebinding: o Host tem que ser o nosso endereço."""
        port = self.server.server_address[1]
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
        return self.headers.get("Host", "") in allowed

    def _token_ok(self, qs: dict[str, list[str]]) -> bool:
        given = _param(qs, "token")
        # compare_digest: compara em tempo constante (não vaza o token pelo tempo)
        return hmac.compare_digest(given.encode(), self.server.token.encode())

    # --- rotas ----------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            self._json(HTTPStatus.FORBIDDEN, {"error": "Host não permitido"})
            return
        url = urlparse(self.path)
        qs = parse_qs(url.query)

        if url.path in {"/", "/index.html"}:
            if not self._token_ok(qs):
                self._send(HTTPStatus.FORBIDDEN, FORBIDDEN_PAGE, "text/html; charset=utf-8")
                return
            self._static("index.html", "text/html; charset=utf-8")
        elif url.path == "/app.js":
            self._static("app.js", "text/javascript; charset=utf-8")
        elif url.path == "/style.css":
            self._static("style.css", "text/css; charset=utf-8")
        elif url.path in FONTS:
            self._static(FONTS[url.path], "font/woff2")
        elif url.path == "/api/scan":
            if not self._token_ok(qs):
                self._json(HTTPStatus.FORBIDDEN, {"error": "token inválido"})
                return
            self._scan(qs)
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "não encontrado"})

    def _static(self, name: str, ctype: str) -> None:
        node = resources.files(__package__).joinpath("static")
        for part in name.split("/"):
            node = node.joinpath(part)
        body = node.read_bytes()
        self._send(HTTPStatus.OK, body, ctype)

    # --- o scan, transmitido com Server-Sent Events -----------------------------

    def _event(self, name: str, data: dict) -> None:
        msg = f"event: {name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
        try:
            self.wfile.write(msg.encode())
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            raise ClientGone from exc

    def _scan(self, qs: dict[str, list[str]]) -> None:
        try:
            job = build_job(qs)
        except ValueError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        # Sem Content-Length: a resposta termina quando fecharmos a conexão.
        self.close_connection = True
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        try:
            report = asyncio.run(self._run_job(job))
            summary = report.to_dict()
            summary["results"] = [result_payload(r) for r in report.results]
            self._event("done", summary)
        except ClientGone:
            # asyncio.run cancela as tarefas que sobraram: o scan para aqui.
            pass

    async def _run_job(self, job: dict) -> ScanReport:
        """Descobre quem está ligado e escaneia, avisando a página a cada passo."""
        hosts, ports = job["hosts"], job["ports"]
        statuses: list[HostStatus] = []
        if job["discovery"] != "off":
            self._event("discovering", {"total": len(hosts)})
            statuses = await discover(hosts, job["timeout"], job["concurrency"])
            self._event("discovery", {"hosts": [asdict(s) for s in statuses]})
            hosts = [s.host for s in statuses if s.alive]
        if job["discovery"] == "only":
            ports = []

        self._event("start", {
            "hosts": hosts,
            "ports": len(ports),
            "port_list": ports,
            "total": len(hosts) * len(ports),
            "version": job["version"],
        })
        report = await scan(
            hosts,
            ports,
            concurrency=job["concurrency"],
            timeout=job["timeout"],
            banner=job["banner"],
            version=job["version"],
            # on_result roda a cada porta terminada: mandamos na hora.
            on_result=lambda r: self._event("result", result_payload(r)),
        )
        report.discovery = statuses
        return report


FORBIDDEN_PAGE = (
    "<!doctype html><meta charset=utf-8><title>ByteScan</title>"
    "<p style='font-family:sans-serif'>Acesso negado: abra a GUI pelo link que o "
    "<code>bytescan --gui</code> mostrou no terminal (ele tem o token).</p>"
).encode()


class GuiServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, host: str = "127.0.0.1", port: int = 0, token: str | None = None, verbose: bool = False):
        self.token = token or secrets.token_urlsafe(24)
        self.verbose = verbose
        super().__init__((host, port), Handler)

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}/?token={self.token}"


def run_gui(port: int = 8765, open_browser: bool = True, console=None) -> int:
    """Sobe o servidor, abre o navegador e fica rodando até Ctrl+C."""
    say = console.print if console else print
    try:
        server = GuiServer("127.0.0.1", port)
    except OSError as exc:
        say(f"Erro: não consegui usar a porta {port} ({exc}). Tente --gui-port 0 para uma porta livre.")
        return 1
    say(f"GUI do ByteScan rodando em: {server.url}")
    say("Deixe este terminal aberto. Ctrl+C para encerrar.")
    if open_browser:
        threading.Timer(0.5, webbrowser.open, args=(server.url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        say("\nGUI encerrada.")
    finally:
        server.server_close()
    return 0


def main() -> int:
    """Atalho do comando `bytescan-gui` (mesmo que `bytescan --gui`)."""
    from ..cli import main as cli_main

    return cli_main(["--gui"])
