# Conceitos de rede por trás do byte-scan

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
perto de *(portas ÷ concorrência) × timeout*. Um `asyncio.Semaphore` limita quantas rodam juntas,
porque cada conexão gasta um *file descriptor* e há limite no sistema (`ulimit -n` no Linux).

## 8. UDP (Etapa 5)

UDP não tem handshake: você manda e torce. Porta fechada costuma responder com ICMP "port unreachable";
porta aberta muitas vezes **não responde nada**, então fica indistinguível de "filtrada". Por isso UDP
scan é lento e impreciso, inclusive no Nmap (`open|filtered`).

## 9. E a nuvem? (Etapa 6)

Em AWS/Azure/GCP, quem decide o que está exposto são os **Security Groups / NSGs**: firewalls virtuais.
Um erro comum é abrir `0.0.0.0/0` (a internet inteira) para portas como 6379 (Redis), 2375 (Docker),
9200 (Elasticsearch) ou 6443 (Kubernetes). Esses serviços muitas vezes não têm senha por padrão.
O diferencial planejado do byte-scan é apontar esses riscos de forma explícita.

## Para ir além

- `man nmap` e o livro gratuito *Nmap Network Scanning* (nmap.org/book)
- RFC 9293 (TCP), seção sobre estabelecimento de conexão
- Wireshark: rode o byte-scan contra `127.0.0.1` com o Wireshark aberto na interface *loopback* e veja os SYN/ACK/RST de verdade.
