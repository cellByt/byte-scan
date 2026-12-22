# ByteScan 🔍

[![testes](https://github.com/cellByt/byte-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/cellByt/byte-scan/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB)
[![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-green)](LICENSE)

> Scanner de portas TCP estilo **Nmap**, escrito do zero em Python para aprender redes e segurança.

```
  _           _
 | |__  _   _| |_ ___   ___  ___ __ _ _ __
 | '_ \| | | | __/ _ \ / __|/ __/ _` | '_ \
 | |_) | |_| | ||  __/ \__ \ (_| (_| | | | |
 |_.__/ \__, |\__\___| |___/\___\__,_|_| |_|
        |___/
```

O objetivo do ByteScan não é substituir o Nmap, e sim **entender como ele funciona por dentro** construindo
cada peça: handshake TCP, concorrência, captura de banner, detecção de serviço, SYN scan com
pacotes crus e, no fim, recursos voltados para **nuvem** que o Nmap não tem.

## ⚠️ Uso ético

Escanear sistemas sem autorização pode ser crime (no Brasil, Lei 12.737/2012).
Use apenas em:

- `127.0.0.1` / sua própria máquina e laboratório (VMs, Docker);
- `scanme.nmap.org`, que o projeto Nmap disponibiliza **para testes leves**;
- sistemas onde você tem permissão por escrito.

## O que já funciona (Etapas 1 a 3 ✅)

- **TCP connect scan** assíncrono (centenas de portas em paralelo com `asyncio`)
- Estados `open`, `closed` e `filtered`, como no Nmap
- **Captura de banner** (SSH, FTP, SMTP se apresentam; para HTTP mandamos um `HEAD`)
- Alvos: IP, nome DNS ou rede CIDR (`192.168.0.0/30`)
- Portas: `22`, `22,80,443`, `1-1024`, `-` (todas as 65535)
- Tabela colorida no terminal + exportação **JSON**
- **Detecção de serviço e versão** pelo banner, com assinaturas (regex): reconhece SSH na porta 2222,
  `OpenSSH 9.6p1`, `nginx 1.24.0`, `MySQL 8.0.36`, Redis, FTP, SMTP, VNC...
- **`-sV`**: probes ativos (manda `HEAD` em portas caladas) e **handshake TLS** para ler o certificado
  (CN, validade, autoassinado, versão do TLS), como o `nmap -sV`
- **Descoberta de hosts**: antes de escanear uma rede, descobre quem está ligado com ping ICMP (pacote montado na
  mão) e "ping" TCP, e mostra a evidência de cada um. `-sn` só descobre, `-Pn` pula a etapa
- 🆕 **Modo `--explain`**: explica em português o que é cada serviço encontrado e por que ele importa. Feito para quem está aprendendo, e o Nmap não tem.

## 🖥️ Interface gráfica

```bash
bytescan --gui
```

Abre o ByteScan no navegador. O visual imita a frente de um switch de rede: cada porta escaneada é
um LED que acende **ao vivo** (verde = aberta, âmbar = filtrada, cinza = fechada). Abaixo do painel
vem a tabela com serviço, versão, certificado TLS e a explicação do `--explain`. A página também mostra
o **comando equivalente no terminal**, para você aprender a CLI enquanto usa a GUI.
É um servidor web local (só `127.0.0.1`, protegido por token), sem nenhuma dependência nova.

![GUI do ByteScan](docs/img/gui.png)

## 📸 Demonstração

Capturas de um teste real contra um laboratório local (SSH falso na 2222, MySQL na 3306, Redis na 6379,
HTTPS autoassinado na 8443 e `python -m http.server` na 31337).

**CLI com `-sV --explain`**: o banner revela o serviço e a versão, e o certificado TLS aparece em vermelho
por ser autoassinado.

![CLI com -sV e --explain](docs/img/cli-sV-explain.png)

**A mesma varredura sem `-sV`**: a 8443 fica só no palpite (`https-alt`) e o site da 31337 aparece como `unknown`.

![CLI sem -sV](docs/img/cli-sem-sV.png)

<details>
<summary>Mais telas da GUI (tela inicial, todas as 65535 portas, erro, celular)</summary>

![GUI: tela inicial](docs/img/gui-inicio.png)
![GUI: scan das 65535 portas, cada LED agrupa 128 portas](docs/img/gui-todas-as-portas.png)
![GUI: alvo vazio](docs/img/gui-erro.png)
<img src="docs/img/gui-celular.png" alt="GUI no celular" width="320">

</details>

## 📡 Descobrir quem está ligado

```bash
bytescan 10.77.0.0/28 -sn
```

```
Hosts ligados
┏━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┓
┃ HOST      ┃ COMO SABEMOS      ┃ LATÊNCIA ┃
┡━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━┩
│ 10.77.0.1 │ echo reply (ping) │  0.48 ms │
│ 10.77.0.2 │ echo reply (ping) │  0.46 ms │
│ 10.77.0.3 │ echo reply (ping) │  0.31 ms │
│ 10.77.0.4 │ echo reply (ping) │  0.31 ms │
│ 10.77.0.5 │ RST da porta 80   │  7.81 ms │
└───────────┴───────────────────┴──────────┘
Descoberta: 5 de 14 host(s) ligado(s) (9 sem resposta; se um deles existe mesmo, use -Pn)
```

O `10.77.0.5` bloqueia ping, mas se entregou ao recusar uma conexão: quem responde "não" também está vivo.
Num laboratório local, escanear essa rede (portas 1-1000, `-sV`) caiu de 30,1 s para 2,8 s.
O ping ICMP precisa de administrador/root; sem isso o ByteScan usa só o TCP.

![Descoberta na GUI](docs/img/gui-descoberta.png)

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

# quem está ligado na minha rede?
bytescan 192.168.0.0/24 -sn

# salvar em JSON
bytescan 127.0.0.1 -p 1-1024 --json resultado.json

# detecção de versão completa (probes + TLS)
bytescan 127.0.0.1 -p 2222,3306,8443,31337 -sV --explain
```

Também funciona sem instalar: `python -m bytescan 127.0.0.1`.

Exemplo de saída (`-sV`, laboratório local):

```
Alvo: 127.0.0.1
┏━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃     PORTA ┃ ESTADO ┃ SERVIÇO ┃ VERSÃO                        ┃ BANNER                                             ┃
┡━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  2222/tcp │ open   │ ssh     │ OpenSSH 9.6p1                 │ SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13             │
│  3306/tcp │ open   │ mysql   │ MySQL 8.0.36                  │ [binário] 8.0.36 abcdefgh                          │
│  8443/tcp │ open   │ https   │ nginx 1.24.0                  │ HTTP/1.1 200 OK                                    │
│           │        │         │                               │ 🔒 TLSv1.3 · CN=painel.lab.local · até 2026-12-16  │
│           │        │         │                               │ · ⚠ autoassinado                                   │
│ 31337/tcp │ open   │ http    │ SimpleHTTP/0.6 Python/3.13.18 │ HTTP/1.0 200 OK                                    │
└───────────┴────────┴─────────┴───────────────────────────────┴────────────────────────────────────────────────────┘
```

Repare: a 2222 e a 31337 não são portas "conhecidas", mas o banner entregou que são SSH e HTTP.
Sem `-sV`, a 31337 aparece como `unknown` (o site fica calado até alguém falar com ele) e a 8443 não
mostra o certificado.

| Opção | O que faz |
|---|---|
| `-p, --ports` | portas a testar (padrão: ~35 mais comuns) |
| `-c, --concurrency` | conexões simultâneas (padrão 300) |
| `-t, --timeout` | segundos de espera por porta (padrão 1.0) |
| `-a, --all` | mostra portas fechadas/filtradas |
| `-sV, --service-version` | detecção de versão: probes ativos + TLS (mais lento) |
| `-sn, --discover-only` | só descobre quais hosts estão ligados |
| `-Pn, --skip-discovery` | pula a descoberta e escaneia todos os hosts |
| `-e, --explain` | modo aprendizado (diz também se o serviço foi palpite ou confirmado) |
| `--no-banner` | não lê banners (mais rápido) |
| `--json ARQ` | salva JSON (`-` imprime na tela) |
| `--gui` | abre a interface gráfica no navegador |
| `--gui-port N` | porta local da GUI (padrão 8765; `0` = qualquer livre) |
| `--no-browser` | com `--gui`, só mostra o link em vez de abrir o navegador |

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
  discovery.py  → quem está ligado: ping ICMP montado na mão + ping TCP
  scanner.py    → o motor: connect scan assíncrono + banner grabbing + probes
  signatures.py → banner → serviço e versão (regex, estilo nmap-service-probes)
  tls.py        → handshake TLS e leitura do certificado X.509
  services.py   → porta → serviço provável + explicações do --explain
  models.py     → estruturas de dados (PortResult, ScanReport)
  gui/          → interface gráfica: servidor local (server.py) + página (static/)
  output.py     → tabela colorida e JSON
tests/          → testes com servidores falsos em 127.0.0.1 (nada vai para a internet)
docs/
  CONCEITOS.md  → os conceitos de rede por trás de cada etapa
  GUIA.md       → guia passo a passo para estudar e evoluir o código
  ROADMAP.md    → as próximas etapas
  adr/          → decisões de arquitetura e o porquê de cada uma (0001 base, 0002 detecção, 0003 GUI, 0004 descoberta)
```

## Roadmap

| Etapa | Tema | Status |
|---|---|---|
| 1 | TCP connect scan, banner, saída bonita, JSON, `--explain` | ✅ |
| 2 | Detecção de serviço/versão pelo banner (assinaturas), `-sV`, certificados TLS | ✅ |
| GUI | Interface gráfica no navegador (`--gui`) | ✅ |
| 3 | Descoberta de hosts (ping sweep TCP/ICMP), `-sn`, `-Pn` | ✅ |
| 4 | **SYN scan** ("half-open") com pacotes crus via Scapy | 🔜 |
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
