# DurtWall Edge Proxy

Serviço Go do Control Plane DurtOne - **não é mais instalado pelo cliente**. Roda na infra do
DurtOne (deploy Docker via `docker-compose.oci.yml`, ver `scripts/oci-deploy/README.md`) como um
fleet compartilhado por todos os tenants: o cliente aponta um CNAME do próprio domínio para esse
fleet, e cada requisição é roteada pelo `Host` header até o tenant certo.

O processo recebe tráfego HTTP puro (a terminação TLS fica na camada de borda onde o fleet estiver
publicado - LB/CDN/proxy com certificado emitido fora do DurtOne; a antiga emissão via API do
Fly.io foi removida junto com o deploy lá), resolve o tenant pelo `Host`,
inspeciona a requisição com Coraza + OWASP CRS embutido (uma engine compartilhada para todos os
tenants nesta fase - regras customizadas por tenant ainda não existem), aplica rate limiting por IP
e encaminha ao upstream daquele tenant.

```powershell
go run . -config config.yaml
```

Configuração mínima (`config.yaml`):

```yaml
port: 8080
rate_limit: 60
rate_burst: 20
control_plane_url: "https://api.durtone.io"
fleet_token: "segredo-compartilhado-com-o-control-plane"
```

Sem `control_plane_url`/`fleet_token`, o processo sobe com uma tabela de roteamento vazia - toda
requisição recebe 404 "domain not configured" até a primeira sincronização bem-sucedida.

## Tabela de roteamento

Em vez de um `upstream`/`mode` fixos no YAML, o processo faz poll de
`GET {control_plane_url}/api/v1/edge/routing-table` a cada 15s, autenticado com `fleet_token`
(o mesmo valor configurado como `EDGE_FLEET_TOKEN` na API - ver `apps/api/.env.example`). A resposta
lista todos os domínios `active` e o config mais recente do tenant de cada um
(`{hostname, tenantId, upstream, mode, alertWebhookUrl, settings}`); a tabela inteira é substituída
a cada poll (`routing.go`). `settings.stealth`/`settings.honeytokens` (booleanos, opcionais) ativam
essas features por tenant.

Envio de logs (`shipLoop`, `logger.go`) usa o mesmo `fleet_token`, e cada evento carrega o
`tenantId` resolvido no momento da requisição - `POST /api/v1/ingest/logs` também tem um caminho de
autenticação por fleet que persiste cada entrada no tenant certo em vez de assumir um único tenant
por token, como funcionava antes.

## DurtShield

Analise os logs JSON emitidos pelo agente e compare os caminhos com um contrato OpenAPI:

```powershell
go run . -discover -logs durtwall.jsonl -openapi openapi.json -output endpoints.json
```

Cada endpoint retornado inclui método, caminho, frequência, status codes e os campos `documented`/`shadow`. Use `-webhook` para enviar alertas dos endpoints Shadow. Esse modo é standalone (roda contra um arquivo local) e não passa pela tabela de roteamento.

## Deception

Requisições que batem num marcador OWASP Top Ten (`isOWASPProbe`, `deception.go` - `/admin`,
`/backup`, `/.env`, `/.git`, `/wp-login`, `/phpmyadmin`, `/etc/passwd`, `../` - mapeando pra A01
Broken Access Control e A05 Security Misconfiguration, ver comentário na função) são desviadas
para um `honeypotStrategy` (`honeypot.go`) em vez de chegar no upstream real, e o IP de origem é
marcado como malicioso (ver "Bloqueio de IP" abaixo). Duas implementações de `honeypotStrategy`:

- **`syntheticHoneypot` (padrão, sempre ativo, roda no fleet gerenciado)**: fabrica a resposta no
  próprio processo, sem container/VM - nunca faz proxy pro upstream real, mesmo pra um tenant já
  confirmado malicioso. Por tenant (dashboard WAF, aba "Decepção"), tem dois modos:
  - **`dynamic`** (default): usa os endpoints que o DurtShield já descobriu daquele tenant
    (`tenantRoute.knownEndpoints`) pra responder com o método/formato esperado, e quando já
    sampleou o `responseShape` (campo->tipo) de uma resposta real daquele endpoint, preenche esse
    esqueleto com valores falsos plausíveis (`fabricateFromShape`) em vez do envelope genérico
    `{id,data}`.
  - **`static`**: serve um `{status,body}` escrito à mão pelo admin do tenant
    (`honeypotStaticTemplate`), verbatim.
  
  Em ambos os modos, injeta um honeytoken (`injectHoneytoken`) - moldado no formato real que o
  DurtWall observou em tráfego legítimo daquele tenant (`shapeProfile`, `shape.go`: segmentos,
  charset, tamanho, prefixo de `Authorization`/`X-Api-Key`/`Cookie`) quando já houver dado
  observado, ou no formato JWT-falso fixo (`honeytokenValueFor`) caso contrário - então uma
  credencial "roubada" do honeypot é rastreável e parecida com uma vazada de verdade.
- **`dockerHoneypotManager` (`honeypot: true` no `config.yaml`, standalone/local apenas)**: sobe
  um container real via Docker SDK e faz proxy pra ele - decoy mais convincente porque é um
  ambiente de fato, mas exige daemon Docker local, que não existe no container compartilhado
  entre tenants. Mantido funcional (`deception_test.go`) só pra esse cenário.

As duas implementam a mesma interface `honeypotStrategy`, então uma futura estratégia baseada na
**Fly Machines API** (uma VM efêmera de verdade por tenant, isolamento real, viável no fleet
compartilhado onde Docker não é) entra no lugar sem precisar tocar em `ServeHTTP` - é o
complemento natural para quando o decoy sintético não bastar (ex. um atacante que tenta manter
sessão/navegar, não só bater um request isolado). Fica como próximo passo, não como bloqueio.

`stealth` e `honeytokens` (JSON `durtone_honeytoken` injetado em respostas de endpoints permitidos,
fora do fluxo de honeypot) já são por tenant, lidos de `settings` na tabela de roteamento - ver
seção acima.

### Bloqueio de IP

Um IP que cai num honeypot é reportado (`pendingBlockedIPs`, `ipblock.go`) no próximo heartbeat
(~15s), a control plane grava com TTL configurável por tenant (`configs.ip_block_ttl_seconds`,
default 24h), e toda instância da fleet - incluindo a que reportou - recebe a lista atualizada de
IPs bloqueados daquele tenant no próximo poll da tabela de roteamento. `ServeHTTP` checa
`tenantRoute.blockedIPs` logo após resolver a rota, **antes** até do rate limiter, e rejeita com
403 (`reason: "ip_blocked"`). Janela de propagação fim-a-fim: até ~30s (um heartbeat + um poll).
