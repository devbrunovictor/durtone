<!-- needlecontext:start -->
## NeedleContext — Memória Procedural do Projeto

> [!CRITICAL]
> **PROIBIÇÃO ABSOLUTA DE ALTERAÇÃO MANUAL:**
> Você NUNCA deve criar, editar ou apagar arquivos dentro de `.needlc/` utilizando ferramentas de manipulação de arquivos (`write_to_file`, `replace_file_content`, scripts ou comandos de terminal/PowerShell/Bash). Toda e qualquer interação com a memória procedural DEVE ser feita EXCLUSIVAMENTE através das ferramentas MCP (`needlc_*`).

### Protocolo de Execução Obrigatório:

1. **Passo Zero Obrigatório (Reflexo Inicial):**
   - Antes de ler arquivos de código da aplicação, planejar ou alterar código, sua PRIMEIRA ferramenta DEVE ser `needlc_get_context` informando a tarefa atual.
   - Caso o MCP não esteja configurado no ambiente, leia `.needlc/context/ACTIVE_CONTEXT.md`.

2. **Gatilhos de Comando Direto do Usuário ("Grave isso", "Nunca altere", etc.):**
   - Sempre que o usuário solicitar para gravar/salvar no NeedleContext, declarar um padrão/layout como definitivo/imutável, ou instruir para nunca alterar sem aprovação prévia:
     👉 **AÇÃO OBRIGATÓRIA:** Invoque IMEDIATAMENTE a ferramenta MCP `needlc_propose_learning` (ou `needlc_record_decision` para decisões arquiteturais). NUNCA crie arquivos markdown diretamente.

3. **Interceptação de Correções:**
   - Quando o usuário corrigir uma abordagem, der feedback de padrão ou indicar uma regra de negócio:
     - Execute `needlc_search` para verificar precedentes.
     - Proponha a regra via `needlc_propose_learning`.
     - Aplique a correção no código e informe ao usuário o ID da proposta gerada para revisão.

**Ordem de Precedência:**
Instrução explícita do usuário na tarefa atual > Decisões em `.needlc/decisions/` > Conhecimento consolidado em `.needlc/knowledge/` > Aprendizados ativos em `.needlc/learnings/` > Padrões observados no código > Suposições do agente.
<!-- needlecontext:end -->

