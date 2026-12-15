"""Testes das assinaturas: banner de verdade -> (serviço, versão)."""

import pytest

from bytescan.signatures import SIGNATURES, identify

# (bytes que o serviço manda, serviço esperado, versão esperada)
CASOS = [
    (b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", "ssh", "OpenSSH 9.6p1"),
    (b"SSH-2.0-dropbear_2022.83\r\n", "ssh", "Dropbear 2022.83"),
    (b"SSH-2.0-Go\r\n", "ssh", "Go"),
    (b"220 (vsFTPd 3.0.5)\r\n", "ftp", "vsftpd 3.0.5"),
    (b"220 ProFTPD 1.3.8 Server (Debian)\r\n", "ftp", "ProFTPD 1.3.8"),
    (b"220 Servidor FTP pronto\r\n", "ftp", None),
    (b"220 mail.exemplo.com ESMTP Postfix (Ubuntu)\r\n", "smtp", "Postfix"),
    (b"220 mx.exemplo.com ESMTP Exim 4.96 Mon, 15 Dec 2026\r\n", "smtp", "Exim 4.96"),
    (b"+OK Dovecot (Ubuntu) ready.\r\n", "pop3", "Dovecot"),
    (b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "imap", "Dovecot"),
    (b"RFB 003.008\n", "vnc", "RFB 3.8"),
    (b"\xff\xfd\x18\xff\xfd\x20", "telnet", None),
    (b"-ERR unknown command 'HEAD'\r\n", "redis", "Redis"),
    (b"-NOAUTH Authentication required.\r\n", "redis", "Redis"),
    (b"J\x00\x00\x00\x0a8.0.36\x00\x08\x00\x00\x00abc", "mysql", "MySQL 8.0.36"),
    (b"Y\x00\x00\x00\x0a5.5.5-10.11.6-MariaDB-0+deb12u1\x00", "mysql", "MariaDB 10.11.6"),
    (b"HTTP/1.1 200 OK\r\nDate: x\r\nServer: nginx/1.24.0\r\n\r\n", "http", "nginx 1.24.0"),
    (b"HTTP/1.1 403 Forbidden\r\nServer: Apache/2.4.58 (Ubuntu)\r\n\r\n", "http", "Apache httpd 2.4.58"),
    (b"HTTP/1.0 200 OK\r\nServer: SimpleHTTP/0.6 Python/3.13.1\r\n\r\n", "http", "SimpleHTTP/0.6 Python/3.13.1"),
    (b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", "http", None),
]


@pytest.mark.parametrize("raw, servico, versao", CASOS)
def test_identifica(raw, servico, versao):
    m = identify(raw)
    assert m is not None
    assert m.service == servico
    assert (m.label() or None) == versao


@pytest.mark.parametrize("raw", [None, b"", b"ola mundo", b"\x00\x01\x02"])
def test_nao_identifica(raw):
    assert identify(raw) is None


def test_server_header_nao_e_confundido_com_corpo():
    # "Server:" no CORPO de uma resposta que não é HTTP não deve casar
    assert identify(b"220 FTP ok\r\nServer: nginx/1.0\r\n").service == "ftp"


def test_todas_as_assinaturas_compilam():
    for sig in SIGNATURES:
        sig.compiled()
