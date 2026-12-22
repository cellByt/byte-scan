"""Testes da descoberta de hosts. Nada sai do computador."""

import asyncio
import json
import socket
import struct

import pytest

from bytescan import cli, discovery
from bytescan.discovery import build_echo_request, checksum, discover, is_our_reply, tcp_ping
from bytescan.models import HostStatus


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- o pacote ICMP ---

def test_checksum_exemplo_da_rfc_1071():
    # A RFC soma estes bytes e chega em ddf2; o checksum é o inverso: 220d.
    assert checksum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220D


def test_checksum_aceita_tamanho_impar():
    assert checksum(b"\x01") == checksum(b"\x01\x00")


def test_echo_request_tem_checksum_valido():
    pacote = build_echo_request(ident=0x1234, seq=7, payload=b"abcdefgh")
    tipo, codigo, _, ident, seq = struct.unpack("!BBHHH", pacote[:8])
    assert (tipo, codigo, ident, seq) == (8, 0, 0x1234, 7)
    assert checksum(pacote) == 0  # refazer a conta com o checksum dentro dá zero


def test_reconhece_so_a_nossa_resposta():
    resposta = struct.pack("!BBHHH", 0, 0, 0, 1, 1) + b"nosso"
    cabecalho_ip = b"\x45" + bytes(19)
    assert is_our_reply(resposta, b"nosso")
    assert is_our_reply(cabecalho_ip + resposta, b"nosso")
    assert not is_our_reply(resposta, b"outro")
    assert not is_our_reply(build_echo_request(1, 1, b"nosso"), b"nosso")  # é pergunta
    assert not is_our_reply(b"", b"nosso")


def test_sem_permissao_para_icmp_devolve_none(monkeypatch):
    def proibido(*_a, **_kw):
        raise PermissionError

    monkeypatch.setattr(discovery.socket, "socket", proibido)
    assert discovery.icmp_sweep(["127.0.0.1"]) is None


def test_icmp_de_verdade_no_loopback():
    achados = discovery.icmp_sweep(["127.0.0.1"], timeout=1)
    if achados is None:
        pytest.skip("sem permissão para abrir socket ICMP")
    assert "127.0.0.1" in achados


# --- o ping TCP ---

async def test_porta_fechada_prova_que_o_host_esta_vivo():
    porta = free_port()
    s = await tcp_ping("127.0.0.1", ports=(porta,))
    assert s.alive and s.method == "tcp"
    assert s.reason == f"RST da porta {porta}"


async def test_porta_aberta_prova_que_o_host_esta_vivo():
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    porta = server.sockets[0].getsockname()[1]
    async with server:
        s = await tcp_ping("127.0.0.1", ports=(porta,))
    assert s.alive and s.reason == f"SYN/ACK da porta {porta}"


async def test_silencio_nao_prova_vida(monkeypatch):
    async def nunca_responde(*_a, **_kw):
        await asyncio.sleep(60)

    monkeypatch.setattr(discovery.asyncio, "open_connection", nunca_responde)
    s = await tcp_ping("10.0.0.1", timeout=0.05)
    assert not s.alive and s.reason == "sem resposta"


# --- a combinação ---

async def test_icmp_primeiro_e_tcp_so_para_quem_calou(monkeypatch):
    batidas = []

    async def tcp_falso(host, timeout):
        batidas.append(host)
        return HostStatus(host, host == "10.0.0.3", "tcp", "RST da porta 80")

    monkeypatch.setattr(discovery, "icmp_sweep", lambda hosts, t: {"10.0.0.2": 1.0})
    monkeypatch.setattr(discovery, "tcp_ping", tcp_falso)
    r = await discover(["10.0.0.3", "10.0.0.2", "10.0.0.1", "127.0.0.1"])
    assert [s.host for s in r] == ["10.0.0.3", "10.0.0.2", "10.0.0.1", "127.0.0.1"]
    assert [s.alive for s in r] == [True, True, False, True]
    assert r[1].method == "icmp" and r[3].method == "local"
    assert sorted(batidas) == ["10.0.0.1", "10.0.0.3"]


# --- a linha de comando ---

@pytest.fixture
def rede_falsa(monkeypatch):
    """10.0.0.1 ligado, 10.0.0.2 calado; anota quais hosts foram escaneados."""

    async def discover_falso(hosts, **_kw):
        return [HostStatus(h, h == "10.0.0.1") for h in hosts]

    escaneados = []
    scan_real = cli.scan

    async def scan_falso(hosts, ports, **kw):
        escaneados.extend(hosts)
        return await scan_real([], ports)

    monkeypatch.setattr(cli, "discover", discover_falso)
    monkeypatch.setattr(cli, "scan", scan_falso)
    return escaneados


def test_cli_so_escaneia_os_vivos(rede_falsa):
    assert cli.main(["10.0.0.1", "10.0.0.2", "-p", "80"]) == 0
    assert rede_falsa == ["10.0.0.1"]


def test_cli_Pn_escaneia_todos(rede_falsa):
    assert cli.main(["10.0.0.1", "10.0.0.2", "-p", "80", "-Pn"]) == 0
    assert rede_falsa == ["10.0.0.1", "10.0.0.2"]


def test_cli_sn_nao_escaneia_e_sai_no_json(rede_falsa, capsys):
    assert cli.main(["10.0.0.1", "10.0.0.2", "-sn", "--json", "-"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert rede_falsa == []
    assert data["targets"] == ["10.0.0.1"]
    assert [h["alive"] for h in data["discovery"]] == [True, False]


def test_cli_ninguem_respondeu(rede_falsa):
    assert cli.main(["10.0.0.2"]) == 0
    assert rede_falsa == []


@pytest.mark.parametrize("args", [["-sn", "-Pn"], ["-sn", "-p", "80"], ["-sn", "-sV"]])
def test_cli_combinacoes_que_nao_fazem_sentido(args):
    with pytest.raises(SystemExit) as exc:
        cli.main(["127.0.0.1", *args])
    assert exc.value.code == 2
