# ADR-0001: Linguagem, modelo de concorrência e organização do código

**Status:** Aceito
**Data:** 2026-12-15

## Contexto
Projeto de portfólio e aprendizado: recriar um scanner de portas estilo Nmap. O autor está começando em
cibersegurança (foco em nuvem e redes). Prioridades, em ordem: **clareza para aprender**, funcionar de
verdade, desempenho razoável, poder evoluir para SYN/UDP scan.

## Decisão
1. **Python 3.10+**, uma única dependência de runtime (`rich`, para a saída).
2. **asyncio** para o connect scan, com um pool de tarefas limitando a concorrência (padrão 300).
   *(Revisado em 2026-12: era um `Semaphore` com uma tarefa por porta; o pool evita criar milhões
   de tarefas de uma vez em scans grandes.)*
3. **Scapy** (opcional, Etapa 4) para o SYN scan, com fallback automático para connect scan sem root.
4. Módulos separados por responsabilidade: entrada (`targets`), motor (`scanner`), conhecimento
   (`services`), dados (`models`), apresentação (`output`, `cli`).

## Opções consideradas

### Concorrência
| | Sequencial | Threads (`ThreadPoolExecutor`) | **asyncio** |
|---|---|---|---|
| Complexidade | Baixa | Baixa | Média |
| Velocidade (1000 portas filtradas, timeout 1 s) | ~1000 s | ~4 s com 300 threads | ~4 s |
| Custo de memória por tarefa | n/a | ~8 MB de pilha reservada por thread | poucos KB |
| Valor de aprendizado | baixo | médio | alto (padrão moderno de I/O) |

Threads funcionariam bem também; escolhemos asyncio porque escala para milhares de conexões sem
custo de thread e porque ensina o modelo usado em ferramentas modernas.

### Linguagem
Go ou Rust dariam mais desempenho, mas Python tem a curva mais suave, é a língua franca de segurança
(Scapy, Impacket) e o gargalo real é a rede, não a CPU.

## Consequências
- ✅ Código curto e legível; testes rodam em menos de 1 s com servidores falsos locais.
- ✅ Trocar o motor (connect → SYN) não mexe na CLI nem na saída.
- ⚠️ `asyncio` exige entender `async/await` (explicado em `CONCEITOS.md`, seção 7).
- ⚠️ Para o SYN scan, o Scapy é síncrono e precisa de root; vamos rodá-lo numa thread separada
  (`asyncio.to_thread`) e revisitar esta decisão na Etapa 4.
