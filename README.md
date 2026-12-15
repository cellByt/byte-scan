# byte-scan 🔍

> Scanner de portas TCP estilo **Nmap**, escrito do zero em Python para aprender redes e segurança.
> *(Nome provisório.)*

```
  _           _
 | |__  _   _| |_ ___   ___  ___ __ _ _ __
 | '_ \| | | | __/ _ \ / __|/ __/ _` | '_ \
 | |_) | |_| | ||  __/ \__ \ (_| (_| | | | |
 |_.__/ \__, |\__\___| |___/\___\__,_|_| |_|
        |___/
```

O objetivo não é substituir o Nmap, e sim **entender como ele funciona por dentro** construindo
cada peça: handshake TCP, concorrência, captura de banner, detecção de serviço, SYN scan com
pacotes crus e, no fim, recursos voltados para **nuvem** que o Nmap não tem.

## ⚠️ Uso ético

Escanear sistemas sem autorização pode ser crime (no Brasil, Lei 12.737/2012).
Use apenas em:

- `127.0.0.1` / sua própria máquina e laboratório (VMs, Docker);
- `scanme.nmap.org`, que o projeto Nmap disponibiliza **para testes leves**;
- sistemas onde você tem permissão por escrito.

## O que já funciona (Etapa 1 ✅)

- **TCP connect scan** assíncrono (centenas de portas em paralelo com `asyncio`)
- Estados `open`, `closed` e `filtered`, como no Nmap
- **Captura de banner** (SSH, FTP, SMTP se apresentam; para HTTP mandamos um `HEAD`)
- Alvos: IP, nome DNS ou rede CIDR (`192.168.0.0/30`)
- Portas: `22`, `22,80,443`, `1-1024`, `-` (todas as 65535)
- Tabela colorida no terminal + exportação **JSON**
- 🆕 **Modo `--explain`**: explica em português o que é cada serviço encontrado e por que ele importa. Feito para quem está aprendendo, e o Nmap não tem.

## Instalação

```bash
git clone https://github.com/cellByt/byte-scan.git
cd byte-scan
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Uso

```bash
# portas mais comuns da sua máquina
bytescan 127.0.0.1

# portas específicas, explicando cada serviço
bytescan scanme.nmap.org -p 22,80,443 --explain

# intervalo, mostrando também as fechadas
bytescan 127.0.0.1 -p 1-1024 --all

# salvar em JSON
bytescan 127.0.0.1 -p 1-1024 --json resultado.json
```

Também funciona sem instalar: `python -m bytescan 127.0.0.1`.

Exemplo de saída:

```
Alvo: 127.0.0.1
┏━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃    PORTA ┃ ESTADO ┃ SERVIÇO  ┃ BANNER                      ┃ O QUE É                                              ┃
┡━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│   22/tcp │ closed │ ssh      │                             │ Acesso remoto seguro a servidores Linux.             │
│ 2222/tcp │ open   │ unknown  │ SSH-2.0-OpenSSH_9.6 FakeLab │                                                      │
│ 8000/tcp │ open   │ http-alt │ HTTP/1.0 200 OK             │ HTTP alternativo, comum em apps de desenvolvimento.  │
└──────────┴────────┴──────────┴─────────────────────────────┴──────────────────────────────────────────────────────┘
```

Repare na porta 2222: o banner diz que é SSH, mas a coluna SERVIÇO diz `unknown`, porque hoje o
palpite é só pelo número da porta. Corrigir isso é a **Etapa 2**.

| Opção | O que faz |
|---|---|
| `-p, --ports` | portas a testar (padrão: ~35 mais comuns) |
| `-c, --concurrency` | conexões simultâneas (padrão 300) |
| `-t, --timeout` | segundos de espera por porta (padrão 1.0) |
| `-a, --all` | mostra portas fechadas/filtradas |
| `-e, --explain` | modo aprendizado |
| `--no-banner` | não lê banners (mais rápido) |
| `--json ARQ` | salva JSON (`-` imprime na tela) |

## Como funciona (versão curta)

```
 você                                   alvo:80
  │ ── SYN ─────────────────────────────▶ │   "posso conectar?"
  │ ◀──────────────────────── SYN/ACK ─── │   porta ABERTA
  │ ── ACK ─────────────────────────────▶ │   conexão feita → lemos o banner
                ou
  │ ◀──────────────────────────── RST ─── │   porta FECHADA
                ou
  │            (silêncio até o timeout)   │   porta FILTRADA (firewall)
```

A explicação completa, com TCP, UDP, portas, firewalls e o SYN scan, está em
**[docs/CONCEITOS.md](docs/CONCEITOS.md)**.

## Estrutura do projeto

```
bytescan/
  cli.py        → argumentos de linha de comando e barra de progresso
  targets.py    → interpreta "1-1024", "10.0.0.0/30", nomes DNS
  scanner.py    → o motor: connect scan assíncrono + banner grabbing
  services.py   → porta → serviço provável + explicações do --explain
  models.py     → estruturas de dados (PortResult, ScanReport)
  output.py     → tabela colorida e JSON
tests/          → testes com servidores falsos em 127.0.0.1 (nada vai para a internet)
docs/
  CONCEITOS.md  → os conceitos de rede por trás de cada etapa
  GUIA.md       → guia passo a passo para estudar e evoluir o código
  ROADMAP.md    → as próximas etapas
  adr/          → decisões de arquitetura e o porquê de cada uma
```

## Roadmap

| Etapa | Tema | Status |
|---|---|---|
| 1 | TCP connect scan, banner, saída bonita, JSON, `--explain` | ✅ |
| 2 | Detecção de serviço/versão pelo banner (assinaturas) | 🔜 |
| 3 | Descoberta de hosts (ping sweep TCP/ICMP) | ⏳ |
| 4 | **SYN scan** ("half-open") com pacotes crus via Scapy | ⏳ |
| 5 | UDP scan | ⏳ |
| 6 | Diferencial nuvem: alertas de exposição (Redis, Docker API, K8s, metadata) e relatório HTML | ⏳ |
| 7 | Empacotamento, PyPI, comparação de desempenho com o Nmap | ⏳ |

Detalhes em [docs/ROADMAP.md](docs/ROADMAP.md).

## Testes

```bash
pytest
```

## Licença

MIT
