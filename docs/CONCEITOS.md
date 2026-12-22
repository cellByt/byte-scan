# Conceitos de rede por trás do ByteScan

Este arquivo explica, do zero, o que você precisa saber para entender (e escrever) um scanner de portas.
Leia na ordem; cada seção prepara a próxima.

## 1. IP: o endereço da máquina

Todo dispositivo numa rede tem um **endereço IP**, como `192.168.0.10` (IPv4) ou `2001:db8::1` (IPv6).
Pense nele como o endereço de um prédio.

- `127.0.0.1` (*localhost*) é sempre **a sua própria máquina**. Perfeito para testar.
- **CIDR** é um jeito de escrever uma faixa de IPs: `192.168.0.0/24` = os 256 endereços de `192.168.0.0` a `192.168.0.255`.
  O número depois da barra diz quantos bits são "fixos": `/24` fixa 24 de 32 bits e sobram 8 (2⁸ = 256 endereços).
- **DNS** traduz nomes em IPs: `scanme.nmap.org` → `45.33.32.156`. No código: `socket.gethostbyname()`.

## 2. Portas: o número do apartamento

Se o IP é o prédio, a **porta** é o apartamento. Uma máquina pode rodar vários serviços ao mesmo tempo,
cada um "escutando" numa porta de **1 a 65535**:

| Porta | Serviço |
|---|---|
| 22 | SSH |
| 80 / 443 | HTTP / HTTPS |
| 3306 | MySQL |
| 6379 | Redis |

As portas 1–1023 são "bem conhecidas" (precisam de admin para abrir). Mas isso é **convenção**, não regra:
nada impede alguém de rodar SSH na porta 2222. Por isso só olhar o número não basta (Etapa 2).

## 3. TCP e o three-way handshake

**TCP** é o protocolo que garante entrega confiável e em ordem (web, SSH, bancos de dados).
Antes de trocar dados, os dois lados fazem um "aperto de mão" em 3 passos:

```
cliente                         servidor
   │ ── SYN ───────────────────▶ │  1. "quero conectar"
   │ ◀──────────────── SYN/ACK ─ │  2. "ok, pode vir"
   │ ── ACK ───────────────────▶ │  3. "combinado"
   │       conexão estabelecida  │
```

**SYN**, **ACK** e **RST** são *flags* (bits ligados) no cabeçalho do pacote TCP.

## 4. Os três estados de uma porta

| O que acontece | Estado | Significado |
|---|---|---|
| Chega **SYN/ACK** | `open` | Tem um serviço escutando. |
| Chega **RST** | `closed` | A máquina está viva, mas não há nada nessa porta. |
| Não chega **nada** | `filtered` | Um firewall provavelmente descartou o pacote em silêncio. |

No Python, isso vira:

```python
try:
    await asyncio.open_connection(host, port)   # handshake completo
    # -> open
except ConnectionRefusedError:                 # recebemos RST
    # -> closed
except asyncio.TimeoutError:                   # silêncio
    # -> filtered
```

É exatamente isso que `bytescan/scanner.py` faz.

## 5. Connect scan vs. SYN scan

- **Connect scan** (Etapa 1, `nmap -sT`): pede ao sistema operacional para conectar de verdade.
  ✅ Simples, não precisa de admin. ❌ Mais lento, e a conexão completa aparece nos logs do alvo.
- **SYN scan** (Etapa 4, `nmap -sS`, o padrão do Nmap como root): nós mesmos montamos o pacote SYN
  "na mão" (*raw socket*). Se vier SYN/ACK, respondemos **RST** e nunca completamos o handshake.
  Por isso é chamado de *half-open*. ✅ Mais rápido e discreto. ❌ Precisa de root/admin e de uma
  biblioteca como **Scapy** para montar pacotes.

## 6. Banner grabbing

Muitos serviços se apresentam assim que você conecta:

```
$ nc scanme.nmap.org 22
SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
```

Isso é o **banner**. Ele revela o software e às vezes a versão, o que ajuda a achar vulnerabilidades
conhecidas (CVEs). Serviços HTTP ficam calados até você pedir algo, então mandamos `HEAD / HTTP/1.0`.

## 7. Concorrência: por que asyncio

Escanear é quase só **esperar** a rede. Sequencialmente, 1000 portas filtradas × 1 s = ~17 minutos.
Com `asyncio` disparamos centenas de tentativas ao mesmo tempo numa única thread; o tempo total fica
perto de *(portas ÷ concorrência) × timeout*. Um *pool* de `concurrency` tarefas limita quantas rodam juntas,
porque cada conexão gasta um *file descriptor* e há limite no sistema (`ulimit -n` no Linux).

## 8. UDP (Etapa 5)

UDP não tem handshake: você manda e torce. Porta fechada costuma responder com ICMP "port unreachable";
porta aberta muitas vezes **não responde nada**, então fica indistinguível de "filtrada". Por isso UDP
scan é lento e impreciso, inclusive no Nmap (`open|filtered`).

## 9. E a nuvem? (Etapa 6)

Em AWS/Azure/GCP, quem decide o que está exposto são os **Security Groups / NSGs**: firewalls virtuais.
Um erro comum é abrir `0.0.0.0/0` (a internet inteira) para portas como 6379 (Redis), 2375 (Docker),
9200 (Elasticsearch) ou 6443 (Kubernetes). Esses serviços muitas vezes não têm senha por padrão.
O diferencial planejado do ByteScan é apontar esses riscos de forma explícita.

## 10. Detecção de serviço: o banner manda mais que o número da porta

A porta é só convenção (seção 2). Para saber **o que** está rodando, olhamos o que o serviço responde
e comparamos com uma lista de **assinaturas**, exatamente como o Nmap faz no arquivo
`nmap-service-probes`. No ByteScan isso fica em `bytescan/signatures.py`.

O processo tem duas partes:

| Parte | Nome no Nmap | O que fazemos |
|---|---|---|
| Esperar o serviço falar primeiro | *NULL probe* | ler o que chega logo após conectar (SSH, FTP, SMTP, MySQL) |
| Provocar uma resposta | *probes* (`GetRequest`, `SSLSessionReq`...) | com `-sV`: mandar `HEAD / HTTP/1.0` em portas caladas e fazer handshake TLS |

O resultado guarda **como** descobrimos (`method` no JSON): `port` (palpite), `banner` (assinatura casou)
ou `tls` (falou TLS, mas não reconhecemos o que tem dentro). Com `-sV`, palpites aparecem com `?`,
igual ao Nmap.

## 11. Expressões regulares (regex) em 5 minutos

Regex é uma mini-linguagem para descrever padrões de texto:

| Símbolo | Significa | Exemplo |
|---|---|---|
| `\A` | começo do texto | `\ASSH-` só casa se o texto COMEÇAR com `SSH-` |
| `^` (com `re.M`) | começo de qualquer linha | `^Server:` acha o cabeçalho em qualquer linha |
| `\d` / `\w` / `\S` | dígito / letra-número-_ / não-espaço | `\d+` casa `8080` |
| `.` `*` `+` `?` | qualquer char / 0+ vezes / 1+ vezes / opcional | `.*?` = "o mínimo possível de qualquer coisa" |
| `[...]` | um dos caracteres | `[\d.]+` casa `2.0` |
| `( )` | grupo de captura | `OpenSSH_([\w.]+)` guarda `9.6p1` |
| `\xff` | o byte 0xFF | usado no Telnet e no MySQL (binários) |

```python
import re
m = re.search(r"\ASSH-[\d.]+-OpenSSH_([\w.]+)", "SSH-2.0-OpenSSH_9.6p1 Ubuntu")
m.group(1)   # '9.6p1'
```

Teste seus regex em https://regex101.com (escolha o "flavor" Python).
Por que a **ordem** das assinaturas importa? FTP e SMTP começam os dois com `220`; se o regex genérico
de FTP viesse primeiro, um servidor de e-mail seria chamado de FTP.

## 12. TLS e certificados X.509

**TLS** é a camada de criptografia do HTTPS, IMAPS, SMTPS etc. Depois do handshake TCP vem um
**handshake TLS**: o cliente manda um *ClientHello*, o servidor responde com a versão escolhida, a
cifra e o seu **certificado X.509**. Por isso, numa porta TLS, ficar esperando um banner não adianta:
o servidor está esperando o *ClientHello*.

O certificado diz:

| Campo | Para que serve no reconhecimento |
|---|---|
| **Subject CN / SAN** | nomes de domínio (às vezes internos: `vpn.interno.empresa`) |
| **Issuer** | quem assinou. Se for igual ao Subject, é **autoassinado** (comum em painéis esquecidos) |
| **Validade** (`notAfter`) | certificado **expirado** = serviço abandonado, bom indício de risco |
| Versão TLS | TLS 1.0/1.1 são obsoletos e inseguros; o normal hoje é 1.2 ou 1.3 |

Um navegador **valida** o certificado e recusa os ruins. Um scanner faz o contrário: desliga a validação
(`ssl.CERT_NONE`) para conseguir VER os ruins. Como não mandamos senha nenhuma pela conexão, isso não
é um problema aqui. Veja `bytescan/tls.py`.

Experimente:
```bash
openssl s_client -connect scanme.nmap.org:443 </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates
```

**SNI** (*Server Name Indication*): um mesmo IP pode hospedar vários sites HTTPS; o cliente diz no
*ClientHello* qual nome quer. Hoje o ByteScan conecta só pelo IP, então pode receber o certificado
"padrão" do servidor. Melhorar isso é um dos desafios do `GUIA.md`.

## 13. A GUI: um servidor web na sua máquina

`bytescan --gui` sobe um **servidor HTTP** em `127.0.0.1` e abre o navegador nele. A página (HTML/CSS/JS
em `bytescan/gui/static/`) é só a "casca"; quem escaneia continua sendo o mesmo `scanner.py`.

**Server-Sent Events (SSE).** Para os resultados aparecerem ao vivo, o navegador abre
`/api/scan?...` com `new EventSource(url)` e o servidor vai escrevendo, sem fechar a resposta:

```
event: result
data: {"host": "127.0.0.1", "port": 22, "state": "open", ...}

```

Cada bloco termina com uma linha em branco. É HTTP comum, de mão única (servidor → navegador),
mais simples que WebSocket.

**Por que um servidor local precisa de segurança?** Porque o seu navegador também visita sites de
terceiros, e qualquer página pode mandar o navegador fazer um pedido para `http://127.0.0.1:8765`:

| Ataque | O que seria | Defesa no ByteScan |
|---|---|---|
| **CSRF** | um site faz seu navegador chamar `/api/scan` e usar seu PC para escanear alguém | **token** aleatório a cada execução, exigido em toda chamada (como no Jupyter) |
| **DNS rebinding** | `malicioso.com` passa a apontar para `127.0.0.1` e o navegador acha que é "o mesmo site" | só aceitamos pedidos com `Host: 127.0.0.1:PORTA` ou `localhost:PORTA` |
| **XSS** | um alvo manda um banner com `<script>` e ele roda na sua página | o JS usa `textContent` (nunca `innerHTML`) e o servidor manda **CSP** proibindo scripts de fora |

Experimente: abra a GUI e apague o `?token=...` da URL. Depois rode
`curl -H "Host: evil.com" "http://127.0.0.1:8765/?token=SEU_TOKEN"` e veja o 403.

## 14. Descoberta de hosts: quem está ligado?

Numa rede `/24` há 254 endereços e talvez 10 máquinas ligadas. Testar portas nos vazios é esperar timeout
à toa. Por isso o ByteScan (como o Nmap) pergunta primeiro "tem alguém aí?".

**ICMP** é o protocolo de avisos da internet. Ele não tem portas: vai direto dentro do pacote IP. O `ping` usa
dois tipos dele, *echo request* (8) e *echo reply* (0):

```
 byte 0    byte 1    bytes 2-3   bytes 4-5       bytes 6-7   resto
 tipo=8    código=0  checksum    identificador   sequência   payload
```

O **checksum** é uma soma de 16 em 16 bits com os bits invertidos no final. Quem recebe refaz a conta com o
checksum incluído: se der zero, o pacote chegou inteiro. Veja `checksum` e `build_echo_request` em `discovery.py`.

**Ping TCP:** muitos firewalls bloqueiam ICMP. Então batemos em portas comuns e olhamos se veio *qualquer* resposta:

| Resposta | O que diz da porta | O que diz do host |
|---|---|---|
| SYN/ACK | aberta | **vivo** |
| RST | fechada | **vivo** (quem diz "não" está em casa) |
| silêncio | filtrada | não prova nada |

**ARP:** na mesma rede local, antes de mandar um pacote IP o sistema pergunta "quem tem 192.168.0.7?" para
descobrir o endereço MAC. Se ninguém responde, o Linux desiste com *host unreachable*. É por isso que o Nmap
usa ARP em redes locais: nenhum firewall comum bloqueia, porque sem ARP a máquina não se comunica.

**Limite:** "não respondeu" não é o mesmo que "desligado". Se você sabe que a máquina existe, use `-Pn`.

## Para ir além

- `man nmap` e o livro gratuito *Nmap Network Scanning* (nmap.org/book)
- RFC 9293 (TCP), seção sobre estabelecimento de conexão
- `nmap-service-probes` (no GitHub do Nmap): as milhares de assinaturas de verdade, ótimo para comparar com as nossas
- Wireshark: rode o ByteScan contra `127.0.0.1` com o Wireshark aberto na interface *loopback* e veja os SYN/ACK/RST de verdade.
