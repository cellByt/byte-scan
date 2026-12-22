# ADR-0004: Descoberta de hosts com ICMP e TCP

**Status:** Aceito
**Data:** 2026-12-22

## Contexto
Ao escanear uma rede (CIDR), a maioria dos endereços costuma estar vazia, e cada porta de um endereço
vazio só termina no timeout. A Etapa 3 descobre quem está ligado antes de testar portas.

## Decisão
1. **ICMP primeiro, TCP para quem calou.** O ping ICMP é um pacote por host. Quem não respondeu (firewall)
   ou todos (se o sistema não deixou abrir o socket) passam pelo ping TCP nas portas 80, 443, 22, 445 e 3389.
   Tanto SYN/ACK quanto RST provam que o host está vivo.
2. **O pacote ICMP é montado na mão** com `struct` e `socket`, sem dependência nova. Um socket só atende todos os hosts.
3. **A descoberta é o padrão**, como no Nmap: `-sn` só descobre e `-Pn` pula a etapa.
4. **Loopback conta como vivo sem perguntar.**

## Opções consideradas para o ICMP
| | chamar o comando `ping` | Scapy | **socket + `struct`** |
|---|---|---|---|
| Precisa de root | não | sim | sim (com `SOCK_DGRAM` em alguns sistemas, não) |
| Dependência nova | não | sim | não |
| Ensina como o pacote é feito | não | em parte | sim |
| Um processo por host | sim (lento em redes grandes) | não | não |

O Scapy continua previsto para a Etapa 4, onde montar pacotes TCP na mão seria trabalho demais.

## Consequências
- ✅ Sem root continua funcionando, só com o ping TCP.
- ✅ Medido num laboratório local (/28, 14 endereços, 5 ligados, portas 1-1000, `-sV`): 30,1 s com `-Pn` e 2,8 s com a descoberta.
- ⚠️ Um host que ignora ICMP e as cinco portas parece desligado. A saída avisa e sugere `-Pn`.
- ⚠️ Um firewall pode responder RST no lugar do host, criando um "vivo" falso.
- ⚠️ No Windows a recusa de conexão demora cerca de 2 s, então a descoberta usa pelo menos 3 s de timeout lá. Ainda não foi testado numa máquina Windows.
- ⚠️ ICMP só para IPv4. Endereços IPv6 usam o ping TCP.
