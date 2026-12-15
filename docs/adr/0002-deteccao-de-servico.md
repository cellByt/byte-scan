# ADR-0002: Detecção de serviço por assinaturas e a dependência `cryptography`

**Status:** Aceito
**Data:** 2026-12-15

## Contexto
A Etapa 2 precisa identificar o serviço pelo que ele responde (não só pelo número da porta) e ler
certificados TLS. Prioridades continuam as do ADR-0001: clareza para aprender, funcionar de verdade.

## Decisão
1. **Assinaturas como dados** (`signatures.py`): uma lista ordenada de `Signature(regex, serviço, produto, versão)`,
   onde a primeira que casar vence. Os bytes são decodificados como **latin-1** para que protocolos binários
   (MySQL, Telnet) possam ser casados byte a byte.
2. **Duas intensidades**, como no Nmap:
   - padrão: só o banner passivo (+ `HEAD` nas portas HTTP conhecidas), sem custo extra;
   - `-sV`: probe HTTP em portas caladas e handshake TLS nas portas de `tls.TLS_PORTS`.
3. **`cryptography`** como segunda dependência de runtime, para ler o certificado.

## Opções consideradas para ler o certificado
| | `ssl.getpeercert()` | `ssl._ssl._test_decode_cert` | **`cryptography`** |
|---|---|---|---|
| Funciona sem validar o certificado | ❌ devolve `{}` com `CERT_NONE` | ✅ | ✅ |
| API pública e estável | ✅ | ❌ privada, precisa de arquivo temporário | ✅ |
| Dependência extra | não | não | sim (wheel pronta em todas as plataformas) |

`getpeercert()` só decodifica certificados que passaram na validação, e um scanner quer ver justamente
os inválidos. A função privada quebraria a qualquer versão do Python. `cryptography` é a biblioteca
padrão de fato em Python para X.509 e também serve para gerar certificados nos testes.

## Consequências
- ✅ Detecta SSH/HTTP em portas não padrão, versão do software e problemas de certificado.
- ✅ Adicionar um serviço novo = adicionar uma linha + um caso de teste.
- ⚠️ `-sV` deixa portas abertas e caladas até ~2× mais lentas (espera passiva + probe).
- ⚠️ Sem SNI: o certificado lido é o padrão do IP. Fica para uma melhoria futura.
