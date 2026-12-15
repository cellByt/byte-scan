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

## 🔜 Etapa 2: detecção de serviço e versão (`-sV` simplificado)
- [ ] Arquivo `signatures.py` com regex → (serviço, versão). Ex.: `^SSH-([\d.]+)-OpenSSH_([\w.]+)` → `ssh / OpenSSH 9.6`
- [ ] Usar o banner para corrigir o palpite da porta (o caso SSH na 2222)
- [ ] Probes por protocolo: TLS handshake na 443 para ler o certificado (CN, validade)
- [ ] Coluna VERSÃO na tabela
- Conceitos novos: expressões regulares, TLS, certificados X.509

## ⏳ Etapa 3: descoberta de hosts
- [ ] "Ping" TCP (tentar 80/443 e considerar vivo se vier SYN/ACK **ou** RST)
- [ ] ICMP echo (precisa de admin) com fallback para o TCP
- [ ] Só escanear portas dos hosts vivos (`-sn` e o comportamento padrão do Nmap)
- Conceitos: ICMP, ARP na rede local

## ⏳ Etapa 4: SYN scan com Scapy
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
