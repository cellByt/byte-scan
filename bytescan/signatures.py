"""Assinaturas: reconhecer o serviço e a versão pelo que ele RESPONDE.

Até a Etapa 1, o nome do serviço era um palpite pelo número da porta.
Agora olhamos o banner (os bytes que o serviço mandou) e comparamos com
uma lista de expressões regulares (regex). É a mesma ideia do arquivo
`nmap-service-probes` do Nmap, só que bem menor e comentada.

COMO LER UMA ASSINATURA
-----------------------
    Signature(r"\\ASSH-[\\d.]+-OpenSSH_([\\w.]+)", "ssh", "OpenSSH", r"\\1")

- O regex procura o padrão no banner. `\\A` = começo do texto inteiro
  (usamos `^` só quando queremos "começo de QUALQUER linha", como nos
  cabeçalhos HTTP).
- `( ... )` é um *grupo de captura*: guarda o pedaço que casou.
- `r"\\1"` na versão quer dizer "use o que o grupo 1 capturou".
  Para "SSH-2.0-OpenSSH_9.6p1" o grupo 1 é "9.6p1".

A ORDEM IMPORTA: a primeira assinatura que casar vence. Por isso as
específicas (OpenSSH, nginx) vêm antes das genéricas (qualquer SSH,
qualquer HTTP).

POR QUE LATIN-1?
----------------
Alguns protocolos mandam bytes binários (MySQL, Telnet). Se decodificar
como UTF-8, bytes inválidos viram "�" e o regex não acha mais nada.
Latin-1 mapeia cada byte 0-255 para exatamente um caractere, sem perder
nada, então `\\xff` no regex casa com o byte 0xFF de verdade.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Signature:
    pattern: str
    service: str
    product: str | None = None
    version: str | None = None  # modelo com \1, \2... (grupos do regex)

    def compiled(self) -> re.Pattern[str]:
        return _compile(self.pattern)


@dataclass(frozen=True)
class ServiceMatch:
    """O que uma assinatura descobriu sobre o serviço."""

    service: str
    product: str | None = None
    version: str | None = None

    def label(self) -> str:
        """Texto para a coluna VERSÃO, ex: "OpenSSH 9.6p1"."""
        return " ".join(p for p in (self.product, self.version) if p)


_CACHE: dict[str, re.Pattern[str]] = {}


def _compile(pattern: str) -> re.Pattern[str]:
    # re.S: o "." também casa com quebra de linha (útil em respostas binárias).
    # re.M: "^" casa no começo de CADA linha (útil para cabeçalhos HTTP).
    if pattern not in _CACHE:
        _CACHE[pattern] = re.compile(pattern, re.S | re.M)
    return _CACHE[pattern]


# --- Assinaturas de quem fala primeiro (o servidor se apresenta) -----------

SIGNATURES: list[Signature] = [
    # SSH: "SSH-<versão do protocolo>-<software>"
    Signature(r"\ASSH-[\d.]+-OpenSSH_([\w.]+)", "ssh", "OpenSSH", r"\1"),
    Signature(r"\ASSH-[\d.]+-dropbear_([\w.]+)", "ssh", "Dropbear", r"\1"),
    Signature(r"\ASSH-[\d.]+-(\S+)", "ssh", r"\1"),

    # FTP: o servidor diz "220" (pronto) e geralmente o nome do software.
    Signature(r"\A220[- ].*?\(vsFTPd ([\d.]+)\)", "ftp", "vsftpd", r"\1"),
    Signature(r"\A220[- ].*?ProFTPD ([\d.]+)", "ftp", "ProFTPD", r"\1"),
    Signature(r"\A220[- ].*?FileZilla Server(?: version)? ([\w.-]+)", "ftp", "FileZilla Server", r"\1"),
    Signature(r"\A220[- ].*?Pure-FTPd", "ftp", "Pure-FTPd"),

    # SMTP: também começa com 220, mas fala de "SMTP"/"ESMTP".
    Signature(r"\A220[- ].*?ESMTP Postfix", "smtp", "Postfix"),
    Signature(r"\A220[- ].*?Exim ([\d.]+)", "smtp", "Exim", r"\1"),
    Signature(r"\A220[- ].*?E?SMTP", "smtp"),
    # FTP genérico fica DEPOIS do SMTP: os dois começam com "220".
    Signature(r"\A220[- ].*?FTP", "ftp"),

    # E-mail (leitura)
    Signature(r"\A\+OK.*?Dovecot", "pop3", "Dovecot"),
    Signature(r"\A\+OK", "pop3"),
    Signature(r"\A\* OK.*?Dovecot", "imap", "Dovecot"),
    Signature(r"\A\* OK.*?IMAP", "imap"),

    # MySQL/MariaDB mandam um "greeting" binário: 3 bytes de tamanho,
    # 1 byte de sequência (0), 1 byte de versão do protocolo (10 = 0x0a)
    # e então a versão em texto terminada por byte zero.
    Signature(r"\A.{3}\x00\x0a(?:5\.5\.5-)?([\d.]+)-MariaDB", "mysql", "MariaDB", r"\1"),
    Signature(r"\A.{3}\x00\x0a(\d[\w.\-]*)\x00", "mysql", "MySQL", r"\1"),

    # VNC: "RFB 003.008" = protocolo Remote Framebuffer versão 3.8
    Signature(r"\ARFB 0*(\d+)\.0*(\d+)", "vnc", "RFB", r"\1.\2"),

    # Telnet começa negociando opções com bytes IAC (0xFF) + comando.
    Signature(r"\A\xff[\xfb-\xfe]", "telnet"),

    # Redis não se apresenta, mas responde a comandos desconhecidos com
    # "-ERR ..." e, se tiver senha, "-NOAUTH ...".
    Signature(r"\A-(?:ERR|NOAUTH|DENIED)\b", "redis", "Redis"),

    # HTTP: a resposta começa com "HTTP/1.1 200 OK". O cabeçalho "Server:"
    # (em qualquer linha, por isso ^ com re.M) costuma dizer o software.
    Signature(r"\AHTTP/[\d.]+ \d{3}.*?^Server: nginx/([\d.]+)", "http", "nginx", r"\1"),
    Signature(r"\AHTTP/[\d.]+ \d{3}.*?^Server: Apache/([\d.]+)", "http", "Apache httpd", r"\1"),
    Signature(r"\AHTTP/[\d.]+ \d{3}.*?^Server: Microsoft-IIS/([\d.]+)", "http", "Microsoft IIS", r"\1"),
    Signature(r"\AHTTP/[\d.]+ \d{3}.*?^Server: ([^\r\n]+)", "http", r"\1"),
    Signature(r"\AHTTP/[\d.]+ \d{3}", "http"),
]

MAX_FIELD = 60  # não deixa um banner gigante estourar a tabela


def _tidy(text: str | None) -> str | None:
    if not text:
        return None
    # tira caracteres de controle (bytes binários) e espaços nas pontas
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:MAX_FIELD] or None


def identify(raw: bytes | None) -> ServiceMatch | None:
    """Compara os bytes recebidos com as assinaturas, na ordem.

    Devolve o primeiro `ServiceMatch` que casar, ou None.
    """
    if not raw:
        return None
    text = raw.decode("latin-1")
    for sig in SIGNATURES:
        m = sig.compiled().search(text)
        if not m:
            continue
        product = _tidy(m.expand(sig.product)) if sig.product else None
        version = _tidy(m.expand(sig.version)) if sig.version else None
        return ServiceMatch(sig.service, product, version)
    return None
