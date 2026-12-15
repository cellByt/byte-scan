"""Mapa porta -> serviço provável, com explicações para quem está aprendendo.

IMPORTANTE: isso é só um *palpite* baseado no número da porta. Um servidor
SSH pode rodar na porta 2222 e um site na 31337. A detecção de verdade vem
do banner (o que o serviço responde): veja `signatures.py` (Etapa 2).

O modo `--explain` (o "algo a mais" que o Nmap não tem) usa a coluna de
explicação para ensinar o que é cada serviço e por que ele importa.
"""

from __future__ import annotations

# porta: (nome, explicação curta em português)
KNOWN_SERVICES: dict[int, tuple[str, str]] = {
    21: ("ftp", "Transferência de arquivos. Antigo e sem criptografia: senha trafega em texto puro."),
    22: ("ssh", "Acesso remoto seguro a servidores Linux. Alvo comum de força bruta."),
    23: ("telnet", "Acesso remoto SEM criptografia. Não deveria existir exposto hoje."),
    25: ("smtp", "Envio de e-mails entre servidores."),
    53: ("dns", "Traduz nomes (google.com) em IPs."),
    80: ("http", "Site sem HTTPS. O tráfego pode ser lido por quem está no caminho."),
    110: ("pop3", "Leitura de e-mails (versão sem criptografia)."),
    111: ("rpcbind", "Serviço RPC do Unix, usado pelo NFS. Raramente deveria ficar exposto."),
    135: ("msrpc", "RPC do Windows. Interno; exposto na internet é sinal de problema."),
    139: ("netbios-ssn", "Compartilhamento de arquivos Windows antigo."),
    143: ("imap", "Leitura de e-mails (versão sem criptografia)."),
    443: ("https", "Site com TLS (criptografado). O padrão da web moderna."),
    445: ("microsoft-ds", "SMB: compartilhamento de arquivos Windows. Explorado pelo WannaCry."),
    993: ("imaps", "IMAP com TLS."),
    995: ("pop3s", "POP3 com TLS."),
    1433: ("ms-sql", "Banco de dados Microsoft SQL Server."),
    1723: ("pptp", "VPN antiga e considerada insegura."),
    2049: ("nfs", "Compartilhamento de arquivos em rede (Linux/Unix)."),
    2375: ("docker", "API do Docker SEM TLS. Exposta = controle total do host!"),
    3000: ("dev-http", "Porta comum de servidores de desenvolvimento (Node, Grafana)."),
    3306: ("mysql", "Banco de dados MySQL/MariaDB. Não deveria estar aberto para a internet."),
    3389: ("rdp", "Área de trabalho remota do Windows. Muito atacado."),
    5000: ("upnp/dev", "Flask, registry Docker ou UPnP, depende do host."),
    5432: ("postgresql", "Banco de dados PostgreSQL."),
    5900: ("vnc", "Controle remoto de tela. Muitas vezes sem senha forte."),
    6379: ("redis", "Banco em memória. Sem senha por padrão: perigoso se exposto."),
    6443: ("kubernetes", "API do Kubernetes. Muito sensível em ambientes de nuvem."),
    8000: ("http-alt", "HTTP alternativo, comum em apps de desenvolvimento."),
    8080: ("http-proxy", "HTTP alternativo / proxies / Tomcat / Jenkins."),
    8443: ("https-alt", "HTTPS alternativo, painéis administrativos."),
    9000: ("http-alt", "Portainer, SonarQube, PHP-FPM e outros."),
    9200: ("elasticsearch", "Elasticsearch. Vazamentos famosos por ficar aberto sem senha."),
    11211: ("memcached", "Cache em memória. Já usado em ataques DDoS de amplificação."),
    27017: ("mongodb", "Banco MongoDB. Outro clássico de vazamento quando exposto."),
}


def service_name(port: int) -> str:
    """Nome provável do serviço numa porta."""
    if port in KNOWN_SERVICES:
        return KNOWN_SERVICES[port][0]
    return "unknown"


# Explicações por NOME, para quando o banner revela o serviço numa porta
# diferente da padrão (ex.: ssh na 2222). Montado a partir da tabela acima.
EXPLAIN_BY_NAME: dict[str, str] = {}
for _name, _text in KNOWN_SERVICES.values():
    EXPLAIN_BY_NAME.setdefault(_name, _text)
EXPLAIN_BY_NAME.update({
    "https": KNOWN_SERVICES[443][1],
    "ssl/unknown": "Fala TLS (criptografado), mas não reconhecemos o serviço por dentro.",
})


def explain(port: int, service: str | None = None) -> str | None:
    """Explicação didática do serviço, ou None se não conhecemos.

    Se `service` for informado (veio do banner), ele tem prioridade sobre
    o número da porta.
    """
    if service and service in EXPLAIN_BY_NAME:
        return EXPLAIN_BY_NAME[service]
    entry = KNOWN_SERVICES.get(port)
    return entry[1] if entry else None
