# Guia passo a passo

Um roteiro para você entender o código da Etapa 1 e começar a Etapa 2 sozinho.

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

## Passo 6: começar a Etapa 2 (sua vez)
Objetivo: a porta 2222 com banner `SSH-2.0-...` deve aparecer como `ssh`.
1. Crie `bytescan/signatures.py` com uma lista de `(regex, nome)`.
2. Crie uma função `identify(banner) -> str | None`.
3. Em `scanner.py`, depois de pegar o banner, use `identify` para sobrescrever `service`.
4. Escreva um teste em `tests/test_signatures.py` **antes** de implementar (TDD).
5. Abra um pull request para você mesmo e revise o diff.

## Fluxo de trabalho com Git
```bash
git checkout -b etapa-2-assinaturas
# ... código + testes ...
pytest
git add . && git commit -m "Etapa 2: detecção de serviço pelo banner"
git push -u origin etapa-2-assinaturas
```
