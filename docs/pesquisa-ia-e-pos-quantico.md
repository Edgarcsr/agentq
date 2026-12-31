# IA, computação quântica e o enquadramento do TCC

Notas de pesquisa de 10/12/2026, depois da pseudo-banca. Reúnem duas coisas: os fatos de novembro e dezembro de 2026 que respondem à crítica de que o tema "não é uma tecnologia de agora", e as mudanças propostas para o trabalho ter cara de TCC de Engenharia da Computação.

> **Atenção às fontes.** Os fatos da seção 1 foram levantados em cobertura de imprensa de poucos dias depois dos acontecimentos. Antes de citar qualquer um deles na monografia, ler e citar a fonte primária (os artigos da Anthropic, o aviso do governo dos EUA, a declaração conjunta e as notas de versão da Valve) e conferir os detalhes, que ainda podem mudar.

## 1. O que aconteceu

### 1.1 Ataque quântico teórico a reticulados estruturados, encontrado por IA (30/11/2026)

A Anthropic publicou quatro artigos teóricos sobre criptografia baseada em reticulados, produzidos por modelos Claude internos, não lançados.

- Um deles descreve um **algoritmo quântico de tempo quase-polinomial contra certas versões de Ring-LWE e Module-LWE**, a matemática por trás do **ML-KEM (FIPS 203) e do ML-DSA (FIPS 204)**, justamente os padrões que o agentq recomenda.
- O ganho só aparece em tamanhos muito maiores que os usados na prática. A própria Anthropic diz que o resultado não tem consequência prática para os sistemas atuais.
- Os outros três artigos vão na direção oposta e aumentam a confiança nos reticulados **sem estrutura**.

Fontes: [The Hacker News](https://thehackernews.com/2026/12/anthropics-ai-discovers-new-attack-on.html); [CyberInsider](https://cyberinsider.com/anthropic-claude-quantum-algorithm-post-quantum-cryptography/); [The Block](https://www.theblock.co/news/ecosystems/2026-12-01-a-complete-nothingburger-anthropic-releases-lattice-cryptography-research-says-findings-pose-no-practical-threat-today-448218); [Zeniteq](https://www.zeniteq.com/editorial/deep-dives/anthropic-s-lattice-attack-and-post-quantum-cryptography-9gs9wg); [DEV Community](https://dev.to/delimitter/anthropic-claude-models-uncover-a-theoretical-attack-on-nist-post-quantum-crypto-math-24oc).

### 1.2 Aviso do governo dos EUA (02/12/2026)

NSA, CISA e ONCD informaram que empresas de IA tinham comunicado descobertas que afetam parte da criptografia em uso, sem ameaça imediata ou generalizada, e pediram que os operadores de redes do governo acelerem a adoção de criptografia pós-quântica.

Fontes: [CNBC](https://www.cnbc.com/2026/12/03/tech-microsoft-anthropic-quantum-crypto-nsa-warning.html); [Al Jazeera](https://www.aljazeera.com/economy/2026/12/3/tech-giants-urge-shift-to-post-quantum-encryption-after-us-govt-warning).

### 1.3 Declaração conjunta das empresas (02 e 03/12/2026)

Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI e Oracle assinaram uma declaração conjunta apoiando a orientação do governo de migrar para os padrões pós-quânticos do NIST o quanto antes. O CEO da Cloudflare, Matthew Prince, falou em migrar para padrões pós-quânticos, "talvez mais apropriadamente chamados de pós-IA".

**Não é uma organização nem um consórcio permanente**: é uma declaração. As fontes divergem sobre quem é o núcleo; a lista de oito empresas aparece em mais de uma.

Fontes: [Windows Central](https://www.windowscentral.com/microsoft/do-not-ignore-this-this-is-no-longer-a-drill-cloudflare-anthropic-microsoft-and-other-major-tech-giants-issue-emergency-statement-as-u-s-government-urges-organizations-to-harden-security-after-alarming-ai-cybersecurity-discovery); [CEO Economy](https://ceoeconomy.com/article/big-tech-rivals-joint-statement-post-quantum-cryptography); [The News](https://www.thenews.com.pk/amp/1426170-its-a-big-deal-cloudflare-ceo-warns-encrypted-systems-need-urgent-upgrade); [Yahoo Finance](https://finance.yahoo.com/technology/ai/articles/200-billion-post-quantum-warning-033242399.html).

### 1.4 Steam adota ML-KEM (08/12/2026)

O Steam Client Beta de 8 de dezembro passou a usar troca de chaves ML-KEM nas conexões persistentes do cliente, como parte do trabalho da Valve de levar o Steam à criptografia pós-quântica.

- Só no beta; não há data para o cliente estável.
- A Valve não diz quais conexões são cobertas, nem se é ML-KEM puro ou híbrido (por exemplo, com X25519).
- As fontes divergem sobre se a proteção vem ligada por padrão.

Fontes: [notas de versão da Valve](https://store.steampowered.com/news/group/4397053/view/713419836693155109); [FOSSwire](https://fosswire.org/news/steam-beta-adds-post-quantum-ml-kem-key-exchange-to-persiste); [The Cyber Sec Guru](https://thecybersecguru.com/news/steam-post-quantum-encryption-ml-kem/); [iXBT Games](https://ixbt.games/en/news/2026/12/09/valve-begins-preparing-steam-for-threats-from-quantum-computers.html).

## 2. O que isso muda no TCC

### 2.1 Atualidade

A crítica da pseudo-banca perde força: no intervalo de nove dias, uma descoberta feita por IA motivou um aviso do governo dos EUA, uma declaração conjunta de oito das maiores empresas de tecnologia e a adoção de ML-KEM por uma plataforma com centenas de milhões de usuários. A migração pós-quântica deixou de ser preparação para o futuro e passou a ser trabalho em andamento, e o inventário criptográfico, que é o que o agentq faz, é o primeiro passo dela (NCCoE, SP 1800-38).

Onde entra no texto: na introdução (1.1, Contexto) e na justificativa.

### 2.2 IA: duas entradas, as duas defensáveis

1. **IA como acelerador da ameaça.** Na desigualdade de Mosca (*x* + *y* > *z*), a criptoanálise assistida por IA encurta *z*, o tempo até um algoritmo deixar de ser seguro, e isso não depende só do hardware quântico. É o que a fala de "padrões pós-IA" resume. Entra na fundamentação (2.4) e motiva o modelo de urgência da seção 3.
2. **IA como usuária da ferramenta.** Um servidor MCP (Model Context Protocol) expõe a análise a agentes de programação (Claude Code, Cursor e outros), que podem fazer o inventário e planejar a migração chamando o agentq. Isso também justifica o nome, que hoje "sugere um agente de IA, e não há nenhum" (lacuna 11 de `tcc.md`).

O que **não** fazer: trocar a detecção sintática por um LLM. O argumento do trabalho é que a detecção é explicável e medida contra um gabarito; a IA entra como consumidora da análise e, no máximo, como triagem opcional dos achados de confiança baixa, avaliada no mesmo corpus.

### 2.3 Cripto-agilidade vira argumento central

O resultado da seção 1.1 mostra que até o substituto recomendado pode precisar de plano B. Consequências para a ferramenta e para o texto:

- **Base de conhecimento declarativa** (`crates/engine/src/knowledge/algorithms.toml`): a recomendação muda sem recompilar. Deixa de ser detalhe de implementação e passa a ser decisão de projeto justificada.
- **Recomendar híbridos** para troca de chaves (X25519MLKEM768), como já fazem TLS e o mercado.
- **Diversificar as famílias**: SLH-DSA (FIPS 205, baseado só em hash) para assinaturas que precisam durar, e HQC (selecionado em 2025 como KEM reserva, NIST IR 8545) como alternativa a reticulados.

## 3. Urgência objetiva

Hoje a urgência sai de uma tabela de duas entradas, risco × propósito (`crates/engine/src/assess.rs`, função `urgency`), com um teto ad hoc para manifestos. A proposta é derivá-la da desigualdade de Mosca, com parâmetros explícitos e auditáveis:

| Parâmetro | Significado | Valor padrão | Configurável |
| --- | --- | --- | --- |
| *x* | Por quanto tempo o dado precisa continuar protegido | Por propósito: cifragem e troca de chaves longo (o dado gravado hoje pode ser decifrado depois); assinatura, a validade do que é assinado | Sim, em `~/.agentq/config.toml` |
| *y* | Quanto tempo a migração leva | Estimativa por tipo de mudança | Sim |
| *z* | Até quando o algoritmo é considerado seguro | Prazos do NIST IR 8547: algoritmos vulneráveis descontinuados em 2030 e proibidos em 2035 | Sim, por cenário (por exemplo, um cenário "pós-IA" mais curto) |

Regras explícitas e citadas completam o modelo: confiança da detecção, procedência (chamada no código, dependência declarada ou só no lockfile), tamanho de chave e ameaça (Shor, Grover ou fraqueza clássica). Cada achado passa a mostrar **quais regras dispararam** ("Alta porque *x* + *y* > *z* no cenário 2030"), e não só o nível.

Ganhos: a nota fica reproduzível e explicável para a banca, e dá para mostrar o inventário se reordenando quando o cenário muda, o que liga a ferramenta diretamente à seção 2.2.

## 4. Cara de Engenharia da Computação

Avaliação do rascunho (`docs/tcc.md`): o conteúdo é sólido e honesto, mas o enquadramento é de artigo de engenharia de software e segurança, e o texto mistura monografia com relatório de andamento.

1. **Separar plano de monografia.** "Como ler este documento", a seção 8 (lacunas), as recomendações dirigidas à banca e a tabela de etapas pendentes vão para um documento de trabalho.
2. **Fundamentação de compiladores e análise estática, com peso igual à de criptografia.**
   - A comparação qScan (léxico, expressões regulares) × agentq (sintático) é a diferença entre linguagens regulares e livres de contexto (hierarquia de Chomsky). Isso explica o "teto léxico" que o próprio qScan mede (recall de 0,47 em apelidos e nomes montados).
   - Parsing com tree-sitter (GLR, incremental), árvore sintática concreta × abstrata.
   - `Bindings` é uma tabela de símbolos com resolução de escopo; o avaliador de valores faz propagação de constantes; invalidar o vínculo na reatribuição (trilha Python) é análise de definições alcançantes.
3. **Formalizar a inferência de propósito como reticulado.** O propósito só é atribuído quando todas as evidências concordam: uma operação de *meet* num reticulado {⊥, assinatura, cifragem, troca de chaves, …, ⊤}. A confiança (baixa < média < alta) é outra ordem. A pasta `docs/lattice-ideas` já apontava para isso.
4. **Capítulo de projeto do sistema**: requisitos funcionais e não funcionais, decisões justificadas (Rust, tree-sitter em vez do front-end do `tsc`, base de conhecimento declarativa, o trait `Analyzer` como ponto de extensão por linguagem), diagramas de componentes e de sequência.
5. **Complexidade e desempenho**: análise linear no tamanho de cada arquivo e arquivos independentes entre si. Medir tempo e memória × linhas de código nos repositórios reais da avaliação, e o *speedup* por número de núcleos.
6. **Verificação e validação**: os testes automatizados, a CI e o harness `cargo run --bin eval` em seção própria.
7. **Interfaces em apêndice.** TUI e GUI somavam cerca de 9.000 linhas, quase o mesmo que o motor de análise; no texto, o peso fica na análise e na avaliação.

Estrutura proposta, no formato ABNT (de preferência com abnTeX2):

1. Introdução
2. Fundamentação: criptografia e ameaça quântica (enxuta) + compiladores e análise estática
3. Trabalhos relacionados
4. Projeto do sistema: requisitos, arquitetura, decisões, modelo formal do reticulado, modelo de urgência
5. Implementação
6. Metodologia de avaliação
7. Resultados: detecção, propósito e desempenho
8. Discussão e ameaças à validade
9. Conclusão

## 5. Arquitetura: motor separado das interfaces

Feito nesta etapa: o crate único virou um workspace, e a análise passou a ser uma biblioteca sem código de interface.

| Crate | Papel |
| --- | --- |
| `engine` | Varredura, parsing, analisadores por linguagem, inferência de propósito, base de conhecimento, avaliação e formatos de relatório |
| `store` | O que as interfaces guardam em `~/.agentq`: configurações, projetos recentes, agendamentos e análises salvas |
| `cli` | O comando `agentq` |
| `tui` | Interface de terminal (ratatui) |
| `gui` | Interface desktop (GPUI), fora do build padrão |
| `eval` | Harness de avaliação, com os baselines de palavras-chave e léxico, que saíram do motor |
| `mcp` | Próximo passo: servidor MCP com as ferramentas `scan`, `explain_finding`, `list_algorithms` e `migration_plan` |

Para o texto, isso responde à crítica do desbalanço entre interface e análise: o motor tem uma fronteira clara, e as interfaces (inclusive agentes de IA, via MCP) são clientes dele.

## 6. Visão de produto: app desktop e nuvem

Ideias do grupo para depois da separação do motor, registradas aqui para não se perderem:

- **App desktop GPUI para macOS e Windows.** Por enquanto, em desenvolvimento, a GUI roda com `cargo gui`; a distribuição empacotada vem depois.
- **Nuvem.** Um painel web (Next.js) em que a pessoa conecta o repositório pelo GitHub. O serviço sobe um contêiner com o repositório e o agentq, faz a análise e devolve o resultado no painel.

Como isso se encaixa na arquitetura:

```text
Painel (Next.js) -> API -> fila de jobs -> worker (contêiner efêmero: clone + engine) -> resultados (banco) -> painel
                                                     \-> SARIF de volta ao GitHub (code scanning)
```

- O worker é só mais um cliente do `engine`, como a CLI e o MCP. A saída JSON, SARIF e CBOM já existe.
- **A análise é estática: o código do usuário nunca é executado**, só lido. Isso reduz muito o risco de rodar repositórios de terceiros. Ainda assim, vale isolar o contêiner (sem rede depois do clone, sistema de arquivos só de leitura, sem capacidades), como já foi feito para rodar o qScan (`eval/external/qscan-docker`).
- Acesso ao GitHub por um GitHub App com permissão só de leitura de conteúdo, e o clone apagado ao fim do job.
- Um passo intermediário mais barato que a nuvem é uma **GitHub Action**: roda o agentq a cada push e publica o SARIF no code scanning. Entrega boa parte do valor sem infraestrutura própria.
- Se "nosso agente" for um LLM fazendo a validação, ele entra como na seção 2.2: consome a análise pelo MCP, faz a triagem dos achados de confiança baixa e escreve o plano de migração, com o acerto medido no corpus anotado.

**Escopo para o TCC.** O plano de projeto vai de fevereiro a dezembro de 2027 e já tem trilhas de linguagem, avaliação em repositórios reais e anotação independente. A nuvem é produto, não pesquisa: na monografia, cabe como trabalho futuro ou, no máximo, como demonstração (a GitHub Action, por exemplo). Ela não deve tirar tempo da avaliação, que é o que a banca vai cobrar.

## 7. Pendências que saem destas notas

- [ ] Ler as fontes primárias da seção 1 e substituir as citações de imprensa.
- [ ] Decidir o plano de linguagens: o `Plano de Projeto.docx` fala em JS/TS, Java e C# (Python e Go condicionais); o `tcc.md` diz Python implementado e Java e Go em seguida.
- [ ] Implementar o modelo de urgência da seção 3, com testes.
- [ ] Implementar o crate `mcp`.
- [ ] Atualizar a base de conhecimento com híbridos, SLH-DSA e HQC (seção 2.3).
- [ ] Reestruturar `tcc.md` conforme a seção 4.
