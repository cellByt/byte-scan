# Roadmap

Cada etapa é pequena o bastante para caber numa semana de estudo e termina com algo que funciona,
testes e uma seção nova em `CONCEITOS.md`.

## ✅ Etapa 1: TCP connect scan
- [x] Interpretar portas (`22,80,1-1024,-`) e alvos (IP, DNS, CIDR)
- [x] Connect scan assíncrono com limite de concorrência
- [x] Estados open / closed / filtered
- [x] Captura de banner (passivo + `HEAD` para HTTP)
- [x] Saída em tabela colorida, barra de progresso e JSON
- [x] Modo `--explain` (diferencial didático)
- [x] Testes com servidores locais falsos

## ✅ Etapa 2: detecção de serviço e versão (`-sV` simplificado)
- [x] Arquivo `signatures.py` com regex → (serviço, versão). Ex.: `\ASSH-[\d.]+-OpenSSH_([\w.]+)` → `ssh / OpenSSH 9.6`
- [x] Usar o banner para corrigir o palpite da porta (o caso SSH na 2222)
- [x] Probes por protocolo: TLS handshake na 443/8443/993... para ler o certificado (CN, validade, autoassinado)
- [x] Probe HTTP ativo em portas caladas (`-sV`), para achar sites em portas estranhas
- [x] Coluna VERSÃO na tabela e campos `version`, `method`, `tls` no JSON
- Conceitos novos: expressões regulares, TLS, certificados X.509 (seções 10 a 12 de `CONCEITOS.md`)
- Ideias para depois: SNI com o nome digitado pelo usuário, mais assinaturas (PostgreSQL, RDP, SMB)

## ✅ Extra: interface gráfica (`--gui`)
- [x] Servidor web local só com a biblioteca padrão (`http.server`), resultados ao vivo por Server-Sent Events
- [x] Formulário com alvos, portas, concorrência, timeout, `-sV`, `--explain`, `--all`; exportar JSON
- [x] Segurança de servidor local: token por execução, checagem de `Host` (DNS rebinding), CSP e `textContent` contra XSS
- Conceitos: HTTP, SSE, CSRF/DNS rebinding, XSS
- Ideias para depois: histórico de scans, comparar dois scans (liga com o `--diff` da Etapa 6), modo escuro/claro

## ✅ Etapa 3: descoberta de hosts
- [x] "Ping" TCP (80, 443, 22, 445, 3389; vivo se vier SYN/ACK **ou** RST)
- [x] ICMP echo montado na mão (precisa de admin) com fallback para o TCP
- [x] Só escanear portas dos hosts vivos, mais `-sn` (só descobrir) e `-Pn` (pular), também na GUI
- [x] Campo `discovery` no JSON, com a evidência de cada host
- Conceitos novos: ICMP, checksum, ARP na rede local (seção 14 de `CONCEITOS.md`)
- Ideias para depois: descoberta por ARP na rede local, nome de cada host via DNS reverso

## 🔜 Etapa 4: SYN scan com Scapy
- [ ] Montar pacote IP/TCP com flag SYN; interpretar SYN/ACK, RST e silêncio
- [ ] Mandar RST depois do SYN/ACK (half-open)
- [ ] Detectar se tem permissão de root; senão, cair para connect scan
- [ ] Comparar velocidade connect vs SYN
- Conceitos: raw sockets, cabeçalhos IP/TCP, Wireshark

## ⏳ Etapa 5: UDP scan
- [ ] Payloads específicos (DNS 53, NTP 123, SNMP 161)
- [ ] Estado `open|filtered`
- Conceitos: UDP, ICMP port unreachable, rate limiting

## ⏳ Etapa 6: diferencial nuvem e relatórios
- [ ] Regras de risco: "Redis aberto sem senha", "API Docker sem TLS", "K8s API exposta"
- [ ] Nota de risco por host (baixo/médio/alto)
- [ ] Relatório HTML bonito para portfólio
- [ ] `--diff`: compara dois JSONs e mostra portas que abriram/fecharam (bom para monitorar a própria infra na nuvem)

## ⏳ Etapa 7: acabamento
- [x] Escolher o nome final: **ByteScan** 😄
- [ ] Publicar no PyPI, badge de CI, GIF de demonstração no README
- [ ] Benchmark contra o Nmap em `127.0.0.1` e em lab com Docker
