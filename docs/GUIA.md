# Guia passo a passo

Um roteiro para você entender o código das Etapas 1 a 3 e praticar estendendo cada uma.

## Passo 0: preparar o ambiente
```bash
git clone https://github.com/cellByt/byte-scan.git && cd byte-scan
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest            # tudo verde? então está pronto
```

## Passo 1: ver o handshake com os próprios olhos
1. Abra um servidor de teste: `python -m http.server 8000`
2. Em outro terminal: `bytescan 127.0.0.1 -p 8000,8001 --all --explain`
3. A 8000 aparece `open` (veio SYN/ACK) e a 8001 `closed` (veio RST).
4. **Desafio:** repita com o Wireshark capturando a interface *loopback*, filtro `tcp.port == 8000 || tcp.port == 8001`.
   Encontre os pacotes SYN, SYN/ACK, ACK e RST.

## Passo 2: ler o código na ordem certa
1. `models.py`: o que é um resultado.
2. `targets.py`: como "1-1024" vira uma lista. Rode `python -c "from bytescan.targets import parse_ports; print(parse_ports('20-25,80'))"`.
3. `scanner.py`: o coração. Leia `scan_port` linha a linha e relacione cada `except` com a tabela de estados em `CONCEITOS.md`.
4. `output.py` e `cli.py`: só apresentação.

## Passo 3: experimentar com concorrência
```bash
time bytescan 127.0.0.1 -p 1-65535 --no-banner -c 50
time bytescan 127.0.0.1 -p 1-65535 --no-banner -c 1000
```
Por que o segundo é mais rápido? O que acontece se você colocar `-c 100000`? (Dica: `ulimit -n`.)

## Passo 4: escanear um alvo real autorizado
```bash
bytescan scanme.nmap.org --explain
```
Compare com `nmap scanme.nmap.org`. As portas batem? Por que algumas podem diferir (timeout, filtragem)?
Seja gentil: o scanme é compartilhado, não rode `-p -` contra ele repetidamente.

## Passo 5: montar um laboratório com Docker
```bash
docker run -d -p 6379:6379 redis
docker run -d -p 2222:22 linuxserver/openssh-server
bytescan 127.0.0.1 --explain -p 2222,6379
```
Agora você tem alvos "vulneráveis" só seus.

## Passo 6: entender a detecção de serviço (Etapa 2)
1. Leia `bytescan/signatures.py` de cima a baixo. Cada `Signature` é um regex + o nome do serviço.
2. Teste uma assinatura no terminal:
   ```bash
   python -c "from bytescan.signatures import identify; print(identify(b'SSH-2.0-OpenSSH_9.6p1\r\n'))"
   ```
3. Em `scanner.py`, siga `scan_port` → `grab_banner` → `apply_detection`. Repare quando o `-sV`
   muda o caminho (probe HTTP em porta calada, TLS nas portas de `tls.TLS_PORTS`).
4. Rode o laboratório do Passo 5 com e sem `-sV` e compare a coluna SERVIÇO:
   ```bash
   python -m http.server 31337 &
   bytescan 127.0.0.1 -p 2222,6379,31337 --explain
   bytescan 127.0.0.1 -p 2222,6379,31337 --explain -sV
   ```
5. Leia um certificado de verdade (alvo público e leve, só a porta 443):
   ```bash
   bytescan scanme.nmap.org -p 22,80 -sV
   ```

## Passo 7: descobrir quem está na sua rede (Etapa 3)
1. Descubra a sua rede (`ip addr` no Linux, `ipconfig` no Windows). Exemplo: `192.168.0.0/24`.
2. Numa rede **sua**, rode `bytescan 192.168.0.0/24 -sn` como usuário comum e depois como administrador.
   Compare a coluna COMO SABEMOS: sem permissão só aparece SYN/ACK e RST; com permissão aparece o ping ICMP.
3. Em `discovery.py`, leia nesta ordem: `build_echo_request`, `icmp_sweep`, `_knock`, `discover`.
4. Meça o ganho: `time bytescan 192.168.0.0/28 -p 1-1000` e a mesma coisa com `-Pn`.

### Desafios
- **Nova assinatura:** suba um PostgreSQL no Docker (`docker run -d -p 5432:5432 -e POSTGRES_PASSWORD=x postgres`).
  Ele não manda banner; descubra um probe que faça ele responder e escreva a assinatura.
  Escreva o teste em `tests/test_signatures.py` **antes** (TDD).
- **Certificado ruim:** gere um certificado expirado com `openssl req -x509 ... -days 0` e veja o aviso vermelho.
- **SNI:** hoje o handshake TLS vai sem nome (só IP). Faça o nome digitado (`exemplo.com`) chegar em
  `tls_probe(server_hostname=...)` e veja como muda o certificado devolvido por servidores com vários sites.

## Fluxo de trabalho com Git
```bash
git checkout -b minha-assinatura-postgres
# ... código + testes ...
pytest
git add . && git commit -m "Assinatura do PostgreSQL"
git push -u origin minha-assinatura-postgres
```
