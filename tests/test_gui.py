"""Testes da GUI: o servidor web local, a segurança dele e o streaming SSE."""

import http.client
import json
import socket
import threading
import time

import pytest

from bytescan.gui.server import GuiServer, build_job


@pytest.fixture
def gui():
    server = GuiServer("127.0.0.1", 0, token="segredo-de-teste")
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield server
    server.shutdown()
    server.server_close()


def get(server, path, host=None):
    port = server.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", path, headers={"Host": host or f"127.0.0.1:{port}"})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp, body


def parse_sse(body: bytes) -> list[tuple[str, dict]]:
    events = []
    for block in body.decode().strip().split("\n\n"):
        lines = dict(line.split(": ", 1) for line in block.splitlines())
        events.append((lines["event"], json.loads(lines["data"])))
    return events


@pytest.fixture
def ssh_server():
    """Servidor SSH falso numa thread separada (a GUI roda asyncio.run em outra)."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    stop = threading.Event()

    def loop():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = sock.accept()
            except OSError:
                continue
            c.sendall(b"SSH-2.0-OpenSSH_9.6p1 Lab\r\n")
            time.sleep(0.2)
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    yield sock.getsockname()[1]
    stop.set()
    sock.close()


def test_pagina_exige_token(gui):
    resp, _ = get(gui, "/")
    assert resp.status == 403
    resp, body = get(gui, "/?token=segredo-de-teste")
    assert resp.status == 200 and b"ByteScan" in body
    assert "default-src 'none'" in resp.getheader("Content-Security-Policy")


def test_api_exige_token(gui):
    resp, _ = get(gui, "/api/scan?targets=127.0.0.1&ports=1")
    assert resp.status == 403
    resp, _ = get(gui, "/api/scan?targets=127.0.0.1&ports=1&token=errado")
    assert resp.status == 403


def test_bloqueia_dns_rebinding(gui):
    resp, _ = get(gui, "/?token=segredo-de-teste", host="site-malicioso.com")
    assert resp.status == 403


def test_arquivos_estaticos(gui):
    for path in ("/app.js", "/style.css", "/fonts/chivo.woff2", "/fonts/chivo-mono.woff2"):
        resp, body = get(gui, path)
        assert resp.status == 200 and body


def test_parametros_invalidos_viram_erro_400(gui):
    resp, body = get(gui, "/api/scan?token=segredo-de-teste&targets=127.0.0.1&ports=99999")
    assert resp.status == 400
    assert "porta fora do intervalo" in json.loads(body)["error"]


def test_scan_transmitido_por_sse(gui, ssh_server):
    path = f"/api/scan?token=segredo-de-teste&targets=127.0.0.1&ports={ssh_server}&timeout=1"
    resp, body = get(gui, path)
    assert resp.status == 200
    assert resp.getheader("Content-Type").startswith("text/event-stream")
    events = parse_sse(body)
    nomes = [e[0] for e in events]
    assert nomes == ["discovering", "discovery", "start", "result", "done"]
    assert events[2][1]["port_list"] == [ssh_server]
    result = events[3][1]
    assert result["state"] == "open"
    assert result["service"] == "ssh"
    assert result["version"] == "OpenSSH 9.6p1"
    assert "o banner revelou ssh" in result["explain"]
    assert events[4][1]["results"][0]["port"] == ssh_server


@pytest.mark.parametrize(
    "qs, erro",
    [
        ({}, "alvo"),
        ({"targets": ["127.0.0.1"], "concurrency": ["0"]}, "concorrência"),
        ({"targets": ["127.0.0.1"], "timeout": ["99"]}, "timeout"),
        ({"targets": ["10.0.0.0/8"]}, "rede grande"),
    ],
)
def test_build_job_valida(qs, erro):
    with pytest.raises(ValueError, match=erro):
        build_job(qs)


def test_build_job_aceita_varios_alvos():
    job = build_job({"targets": ["127.0.0.1, 127.0.0.1 localhost"], "ports": ["22,80"], "sv": ["1"]})
    assert job["hosts"] == ["127.0.0.1"]
    assert job["ports"] == [22, 80]
    assert job["version"] is True and job["banner"] is True


def test_nao_serve_arquivos_fora_da_lista(gui):
    for path in ("/fonts/../server.py", "/static/app.js", "/fonts/OFL.txt"):
        resp, _ = get(gui, path)
        assert resp.status == 404


def test_gui_so_descoberta_nao_testa_portas(gui):
    resp, body = get(gui, "/api/scan?token=segredo-de-teste&targets=127.0.0.1&discovery=only")
    events = parse_sse(body)
    assert [e[0] for e in events] == ["discovering", "discovery", "start", "done"]
    assert events[1][1]["hosts"][0]["alive"] is True
    assert events[3][1]["results"] == []


def test_gui_pular_descoberta(gui, ssh_server):
    path = f"/api/scan?token=segredo-de-teste&targets=127.0.0.1&ports={ssh_server}&discovery=off"
    _, body = get(gui, path)
    assert [e[0] for e in parse_sse(body)] == ["start", "result", "done"]


def test_build_job_modo_de_descoberta_invalido():
    with pytest.raises(ValueError, match="descoberta"):
        build_job({"targets": ["127.0.0.1"], "discovery": ["talvez"]})
