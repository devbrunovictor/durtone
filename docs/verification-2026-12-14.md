# Relatório de Verificação — DurtOne (2026-12-14)

## 1. Linha de base do ambiente

| Item | Versão / Status |
|---|---|
| Node | v24.14.1 |
| Bun | 1.4.0 (gerenciador do workspace — `bun.lock`) |
| pnpm | 10.12.1 instalado, mas **não suportado** pelo workspace (avisa que o campo `workspaces` do package.json não é pnpm) — usar Bun |
| Go | 1.27.0 windows/amd64 |
| Playwright | 1.66.0 (local, `@playwright/test` em devDependencies da raiz); 1.62.1 global causa conflito com `npx` — usar `bunx` |
| Instalação | `bun install` → 701 installs / 867 packages, sem mudanças |
| Chromium E2E | Chrome Headless Shell 160.0.8195.19 (playwright v1259) instalado |

> Observação: com `npx playwright test`, o CLI **global** 1.62.1 é resolvido contra o runner local 1.66.0 e quebra a descoberta de testes ("did not expect test() to be called"). Comando correto: `bunx playwright test`.

## 2. Matriz de verificação por módulo

| Módulo | Build | Start | Test | Veredito | Comando de evidência |
|---|---|---|---|---|---|
| apps/api | ✅ `tsc --noEmit` | ✅ `/health` respondeu 200 (usado pelo project `setup` do Playwright) | ✅ 32 pass / 0 fail | **executável** | `cd apps/api && bun run check && bun test` · start: `bun --env-file=apps/api/.env.test apps/api/src/index.ts` |
| apps/dashboard | ✅ `next build` (29 rotas estáticas, EXIT=0) | ✅ `next dev -p 3001` serviu `/` e `/termos` no Chromium headless | ⚠️ lint: 4 erros/4 warnings pré-existentes; typecheck ✅ | **parcialmente funcional** | `cd apps/dashboard && bun run build` / `bun run typecheck` / `bun run lint` |
| apps/durtguardian | ✅ `tsc --noEmit` | ⚠️ sobe ("worker started") e encerra no 1º ciclo sem Postgres (`connect ECONNREFUSED`) | ✅ 7 pass / 0 fail | **executável** (requer `bun run db:up`) | `cd apps/durtguardian && bun run check && bun test` |
| apps/durtscope | ✅ `tsc --noEmit` | ⚠️ idem durtguardian (depende de Postgres) | ❌ 0 arquivos de teste (script existe, suíte vazia) | **parcialmente funcional** | `cd apps/durtscope && bun run check && bun test` |
| apps/durtwall (Go) | ✅ `go build ./...` | — (binário/pool gerenciado) | ✅ `go test ./...` ok | **executável** | `cd apps/durtwall && go vet ./... && go test ./...` |
| packages/crypto | — (lib, export TS direto) | — | ✅ 4 pass | **executável** | `cd packages/crypto && bun test` |
| packages/identity-providers | — | — | ✅ 11 pass (2 arquivos) | **executável** | `cd packages/identity-providers && bun test` |
| packages/payments | ✅ (compila via consumidores: apps/api) | — | sem suíte | **executável** | consumido por `apps/api/src/index.ts` (`createSubscriptionCheckout`) |
| packages/cloud-providers | ✅ (compila via apps/api) | — | sem suíte | **executável** | consumido por `apps/api/src/index.ts` (`testCloudAccountConnection`) |
| packages/database | ⚠️ sem import no código, mas é a **fonte canônica** do schema Drizzle + migrations (aplicadas manualmente via psql) | — | sem suíte | **mantido** (não é código morto) | `packages/database/drizzle/*.sql` |
| packages/types | ❌ importado por **ninguém**; `WafConfigInput` defasado vs `configSchema` | — | — | **REMOVIDO** (código morto) | — |

## 3. Resumo da execução de testes

| Framework | Suite | Total | Passed | Failed | Skipped | Duração |
|---|---|---|---|---|---|---|
| bun test | apps/api | 32 | 32 | 0 | 0 | ~0,27s (antes das correções: 31/7/38) |
| bun test | apps/durtguardian | 7 | 7 | 0 | 0 | 0,06s |
| bun test | packages/crypto | 4 | 4 | 0 | 0 | 0,04s |
| bun test | packages/identity-providers | 11 | 11 | 0 | 0 | 0,28s |
| go test | apps/durtwall | 1 package | ok | 0 | 0 | 2,1s (uncached) |
| Playwright | setup + chromium | 3 | 3 | 0 | 0 | ~11–12s |
| **Total** | | **58** | **57** | **0** | **0** | |

### Falhas encontradas e causa-raiz (antes das correções — todas em código WIP não commitado)

1. **`apps/api/src/config.test.ts` (4 falhas)** — `ZodError: "upstream cannot point to the DurtOne API itself (self-proxy loop)"`. Causa: `config.ts` passou a bloquear toda a família loopback (`localhost`/`127.0.0.1`/`::1`/`0.0.0.0`) e as fixtures usavam `http://localhost:3001`. Correção: fixtures trocadas para `http://app.cliente.com.br:3001` + novo teste de rejeição de loopback. **Nenhuma lógica alterada.**
2. **`apps/api/src/durtmask-prod.test.ts` (2 falhas)** — `isPresidioConfigured()`/`isDarkWebFeedConfigured()` retornavam `true`. Causa: `bun test` carrega `apps/api/.env.test` (que define `PRESIDIO_URL`/`DARKWEB_FEED_URL`) e `presidio.ts:16`/`darkweb.ts:22` capturam o env em const de módulo no import. Correção: import dinâmico dos módulos **depois** de limpar o env no `beforeAll`.
3. **`apps/api/src/durtmask.test.ts` (1 falha)** — `listLeaks()` retornava 1 em vez de ≥3 seeds. Causas combinadas: `.env.test` define `DARKWEB_FEED_URL` (seeds desligados por design) + estado de módulo compartilhado entre arquivos de teste no mesmo processo do bun. Correção: helper test-only `__resetMockLeaksForTests()` em `durtmask.ts` + isolamento de env por suíte.
4. **`apps/api/src/e2e-durtmask.ts` (12 erros de tsc)** — script E2E em estilo JS sem tipos (`req(path, options = {})`). Correção: tipagem mínima (`Record<string, unknown>`, `RequestInit`).

Nenhum teste foi pulado/skippado.

## 4. Configuração do Playwright

- Config: `playwright.config.ts` (raiz). Testes: `tests/e2e/setup/e2e-setup.ts`, `tests/e2e/smoke.spec.ts`.
- **Projects**: `setup` (checa `GET /health` da API; base URL :3000) → `chromium` com `dependencies: ['setup']`. Sem hooks globais; ordem via `projects[].dependencies`.
- **webServer array** (sobe sozinho, sem intervenção humana):
  - API: `bun --env-file=apps/api/.env.test apps/api/src/index.ts` (:3000, `reuseExistingServer`)
  - Dashboard: `bun run --filter dashboard dev` (:3001, `reuseExistingServer`)
- `bunx playwright test --list` → 3 testes em 2 projects, sem erro de configuração.
- Execução seletiva: `bunx playwright test --project=chromium` (roda `setup` antes, via dependency).
- Execução headless completa: **3 passed** (2× em rodadas separadas).

## 5. Relatório de drift da knowledge base (incremental)

| Arquivo alterado/removido | Documento afetado | Status |
|---|---|---|
| `apps/api/src/flyCerts.ts` + `flyCerts.test.ts` (removidos) | `knowledge_base/knowledge_base.md`, `knowledge_base/sprint_plan.md`, `knowledge_base/user_flow.txt`, `README.md`, `docs/GETTING_STARTED.md`, `apps/durtwall/README.md`, `apps/api/.env.example`, `packages/payments/src/abacatepay.ts` (comentário) | ✅ sincronizados |
| `fly.{api,durtguardian,durtscope}.toml`, `apps/durtwall/fly.toml`, `.github/workflows/fly-deploy-*.yml` (removidos) | `README.md` (seção de deploy substituída por OCI/Docker Compose) | ✅ sincronizado |
| `apps/api/src/index.ts` (rotas de domínios sem emissão de certificado) | `README.md` (fluxo local), `knowledge_base/sprint_plan.md` (Edge Proxy Deployment), `apps/dashboard/src/app/dashboard/services/waf/page.tsx` (botão "Reverificar" removido — a rota `/domains/:id/recheck` não existe mais) | ✅ sincronizado |
| `tests/e2e/*` + `playwright.config.ts` (novos) | `knowledge_base/knowledge_base.md` (nova seção "Verificação de Qualidade"), `README.md` (seção Checks) | ✅ sincronizado |
| `docker-compose.local.yml`, `apps/dashboard/Dockerfile`, `apps/dashboard/src/app/privacidade/page.tsx` (menções Fly) | — (corrigidos in-place) | ✅ |
| `knowledge_base/knowledge_base.txt`, `knowledge_base/mvp_scope.md` | sem menção a Fly.io | sem drift |
| `.needlc/` | MCP `needlc_*` indisponível neste ambiente; alteração manual é proibida pelo protocolo | ⚠️ não tocado |

Comentários aspiracionais sobre honeypot via Fly Machines API (`apps/durtwall/honeypot.go`, `sprint_plan.md` backlog) foram mantidos: são estratégia futura não implementada, não código legado.

## 6. Bloqueios e próximos passos (por prioridade)

1. **P1 — Dashboard `bun run check` falha no lint** (4 erros pré-existentes, arquivos em WIP não commitado — não alterados para não mexer em lógica em andamento):
   - `apps/dashboard/src/app/dashboard/itdr/page.tsx:28` — `Date.now()` durante render (`react-hooks/purity`); mover para `useEffect`/estado.
   - `apps/dashboard/src/components/marketing.tsx:18,35` — `<a>` para rota interna; usar `next/link`.
   - `apps/dashboard/src/hooks/use-idle-logout.ts:15` — escrita em ref durante render (`react-hooks/refs`); mover para `useEffect`.
2. **P1 — Ativação de domínios ficou manual** após a remoção da emissão de certificados do Fly: domínio nasce `pending_dns` e precisa virar `active` no Postgres. Criar fluxo de provisionamento pela camada de borda (LB/Cloudflare/Let's Encrypt) + ativação automática (todo já registrado em `sprint_plan.md`).
3. **P2 — Workers derrubam o processo no 1º ciclo sem Postgres** (`durtguardian`/`durtscope`): adicionar retry/backoff em vez de crash.
4. **P2 — apps/durtscope sem nenhuma suíte de teste** (0 arquivos; `bun test` falha por ausência).
5. **P2 — pnpm no toolchain**: instalado mas incompatível com o workspace Bun; remover ou padronizar.
6. **P3 — CI para o E2E**: `.github/workflows/` tem só `quality.yml` após a remoção dos fly-deploy; criar workflow `e2e.yml` rodando `bunx playwright test`.
7. **P3 — apps/durtwall**: build multi-arch `arm64` pendente (todo já em `sprint_plan.md`).
8. **P3 — Expandir o smoke Playwright** (login com auth local do `.env.test`, rota de API via `request` fixture; o script standalone `apps/api/src/e2e-durtmask.ts` é candidato a virar spec).

### Limpezas executadas nesta verificação
- Removido: `fly.api.toml`, `fly.durtguardian.toml`, `fly.durtscope.toml`, `apps/durtwall/fly.toml`, `apps/api/src/flyCerts.ts`, `apps/api/src/flyCerts.test.ts`, 4 workflows `fly-deploy-*`, `packages/types` (pacote morto), `apps/durtwall/durtwall.exe(.~)`.
- Adicionado: `playwright.config.ts`, `tests/e2e/setup/e2e-setup.ts`, `tests/e2e/smoke.spec.ts`, `@playwright/test@1.66.0` (devDep da raiz), entradas de gitignore (`test-results/`, `playwright-report/`, `.auth/`).
