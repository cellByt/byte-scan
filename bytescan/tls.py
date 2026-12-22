"""Probe TLS: fazer o handshake TLS e ler o certificado do servidor.

O QUE É TLS?
------------
TLS (o "S" do HTTPS) é a camada que criptografa a conexão. Antes de
qualquer dado, cliente e servidor fazem um *handshake TLS* (por cima do
handshake TCP), e nele o servidor mostra o seu **certificado X.509**:
um documento assinado que diz "eu sou o example.com, válido até tal data,
assinado pela autoridade tal".

Esse certificado é ouro para reconhecimento:
- o CN/SAN revela nomes de domínio internos ("painel.interno.empresa");
- certificado **expirado** ou **autoassinado** é sinal de serviço esquecido;
- a versão do TLS (TLSv1.0 é velha e insegura) e a cifra negociada.

POR QUE NÃO VALIDAMOS O CERTIFICADO?
------------------------------------
Um navegador recusa certificados inválidos. Um scanner quer justamente
VER os inválidos, então desligamos a verificação (CERT_NONE). Isso é
seguro aqui porque não mandamos nenhum segredo pela conexão.

Com CERT_NONE o Python não decodifica o certificado para nós
(`getpeercert()` devolve vazio), então pegamos os bytes crus (DER) e
lemos com a biblioteca `cryptography`.
"""

from __future__ import annotations

import asyncio
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID

# Portas onde é comum o serviço já começar em TLS.
TLS_PORTS = {443, 465, 636, 853, 993, 995, 2376, 5986, 6443, 8443, 9443}
# Dessas, as que costumam ser HTTPS (vale mandar um HEAD por dentro do TLS).
HTTPS_PORTS = {443, 2376, 5986, 6443, 8443, 9443}


@dataclass
class TlsInfo:
    """O que descobrimos no handshake TLS."""

    version: str | None = None         # ex: "TLSv1.3"
    cipher: str | None = None          # ex: "TLS_AES_256_GCM_SHA384"
    subject: str | None = None         # CN do certificado (para quem ele foi emitido)
    issuer: str | None = None          # quem assinou
    not_after: str | None = None       # validade (ISO 8601)
    expired: bool = False
    self_signed: bool = False
    san: list[str] = field(default_factory=list)  # nomes alternativos (DNS)

    def warnings(self) -> list[str]:
        out = []
        if self.expired:
            out.append("certificado EXPIRADO")
        if self.self_signed:
            out.append("autoassinado")
        if self.version in {"SSLv3", "TLSv1", "TLSv1.1"}:
            out.append(f"{self.version} é obsoleto")
        return out

    def summary(self) -> str:
        """Uma linha curta para a tabela."""
        parts = [p for p in (self.version, f"CN={self.subject}" if self.subject else None) if p]
        if self.not_after:
            parts.append(f"até {self.not_after[:10]}")
        parts += [f"⚠ {w}" for w in self.warnings()]
        return " · ".join(parts)


def _client_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # queremos ver até os certificados ruins
    # Aceita versões antigas também, para conseguir DETECTÁ-las.
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    return ctx


def _name(name: x509.Name) -> str | None:
    """Pega o CN (Common Name) ou, se não houver, a organização."""
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        attrs = name.get_attributes_for_oid(oid)
        if attrs:
            return str(attrs[0].value)
    return name.rfc4514_string() or None


def parse_certificate(der: bytes, now: datetime | None = None) -> TlsInfo:
    """Lê um certificado em formato DER e extrai o que interessa."""
    cert = x509.load_der_x509_certificate(der)
    now = now or datetime.now(timezone.utc)
    not_after = cert.not_valid_after_utc
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    return TlsInfo(
        subject=_name(cert.subject),
        issuer=_name(cert.issuer),
        not_after=not_after.isoformat(timespec="seconds"),
        expired=not_after < now,
        self_signed=cert.subject == cert.issuer,
        san=san[:10],
    )


async def tls_probe(
    host: str,
    port: int,
    timeout: float,
    http_probe: bytes | None = None,
) -> tuple[TlsInfo, bytes] | None:
    """Abre uma conexão TLS, lê o certificado e (opcional) manda um pedido.

    Devolve (TlsInfo, bytes_da_resposta) ou None se não for TLS.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=_client_context(), server_hostname=None),
            timeout=timeout,
        )
    except (asyncio.TimeoutError, ssl.SSLError, ConnectionError, OSError):
        return None

    data = b""
    try:
        sslobj: ssl.SSLObject = writer.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True)
        try:
            info = parse_certificate(der) if der else TlsInfo()
        except ValueError:
            # certificado que a biblioteca não consegue ler: ainda é TLS
            info = TlsInfo()
        info.version = sslobj.version()
        cipher = sslobj.cipher()
        info.cipher = cipher[0] if cipher else None

        if http_probe:
            try:
                writer.write(http_probe)
                await writer.drain()
                data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
            except (asyncio.TimeoutError, ssl.SSLError, ConnectionError, OSError):
                pass
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=timeout)
        except (asyncio.TimeoutError, ssl.SSLError, ConnectionError, OSError):
            pass
    return info, data
