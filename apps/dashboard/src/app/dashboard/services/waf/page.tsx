"use client";

import { FormEvent, useState } from "react";
import { AlertTriangle, Check, Copy, Globe, Save, Trash2 } from "lucide-react";
import { apiDelete, apiGet, apiPost, apiPut } from "@/lib/api/client";
import { useEditableResource } from "@/hooks/use-editable-resource";
import { usePollingResource } from "@/hooks/use-polling-resource";
import { useRefreshable } from "@/hooks/use-refreshable";
import { useDashboardShell } from "@/components/dashboard-shell-context";
import { CollapsibleForm, EmptyState, HelpCallout, Pagination, SectionHeading, ServiceBackLink } from "@/components/dashboard-ui";

type HoneypotStaticTemplate = { status: number; body: string };
type Config = {
  upstream: string;
  mode: "block" | "monitor";
  alertWebhookUrl?: string;
  customRules?: string;
  customRulesError?: string | null;
  honeypotMode?: "dynamic" | "static";
  honeypotStaticTemplate?: HoneypotStaticTemplate | null;
  ipBlockTtlSeconds?: number;
  probeWhitelist?: string;
};
type BlockedIp = { ip: string; reason: string; expiresAt: string };
type HoneypotHit = { method: string; path: string; status: number; remoteIp: string | null; reason: string | null; timestamp: string };
type Tab = "config" | "domains" | "rules" | "deception";

const EDGE_HOSTNAME = process.env.NEXT_PUBLIC_EDGE_HOSTNAME ?? "edge.durtone.io";

const STATUS_LABEL: Record<string, string> = {
  pending_dns: "Aguardando DNS",
  active: "Ativo",
  error: "Erro",
};

function statusClass(status: string) {
  if (status === "active") return "status-tag documented";
  if (status === "error") return "status-tag shadow";
  return "status-tag";
}

function CnameChip() {
  const [copied, setCopied] = useState(false);
  async function copy() {
    await navigator.clipboard.writeText(EDGE_HOSTNAME);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }
  return <span className="copy-chip">{EDGE_HOSTNAME}<button type="button" onClick={copy} aria-label="Copiar hostname">{copied ? <Check size={13} /> : <Copy size={13} />}</button></span>;
}

function WafConfigTab() {
  const resource = useEditableResource<Config>({
    fetcher: () => apiGet<Config>("/api/v1/config"),
    saver: (value) => apiPut<Config>("/api/v1/config", value),
  });
  const { value: config, dirty, status, error, update, discard, save } = resource;

  if (!config || status === "loading") return <div className="loader-line" />;

  const hasData = Boolean(config.upstream);

  function submit(event: FormEvent) {
    event.preventDefault();
    void save();
  }

  return <>
    <HelpCallout title="Como funciona">
      Aponte o <strong>upstream</strong> para o endereço real da sua aplicação (ex.: <code>https://app-interna:3000</code>). Em <strong>Bloquear ameaças</strong> o DurtWall rejeita o tráfego malicioso; em <strong>Somente monitorar</strong> ele só registra, sem bloquear — use esse modo pra validar antes de ativar o bloqueio de verdade.
    </HelpCallout>
    <CollapsibleForm hasData={hasData} title="Configuração do WAF" summary={<small className="muted">{config.upstream} · {config.mode === "block" ? "Bloqueando" : "Monitorando"}</small>}>
      <form className="panel settings-panel" onSubmit={submit}>
        <label>Upstream da aplicação<input type="url" value={config.upstream} onChange={(event) => update({ upstream: event.target.value })} required /></label>
        <div><span className="field-label">Modo de operação</span><div className="segmented">{(["block", "monitor"] as const).map((mode) => <button type="button" key={mode} className={config.mode === mode ? "selected" : ""} onClick={() => update({ mode })}>{mode === "block" ? "Bloquear ameaças" : "Somente monitorar"}</button>)}</div></div>
        <label>Webhook de alertas <span className="optional">opcional</span><input type="url" value={config.alertWebhookUrl ?? ""} onChange={(event) => update({ alertWebhookUrl: event.target.value })} placeholder="https://hooks.slack.com/..." /></label>
        {error && <div className="notice error"><AlertTriangle size={16} />{error}</div>}
        <div className="form-actions">
          <span className="muted">{dirty ? "Alterações não salvas." : "Configuração aplicada ao fleet do DurtWall na próxima sincronização."}</span>
          {dirty && <button className="text-button" type="button" onClick={discard}>Descartar</button>}
          <button className="primary-button" type="submit" disabled={status === "saving"}><Save size={16} /> {status === "saving" ? "Salvando..." : "Salvar configuração"}</button>
        </div>
      </form>
    </CollapsibleForm>
  </>;
}

function RulesTab() {
  const resource = useEditableResource<Config>({
    fetcher: () => apiGet<Config>("/api/v1/config"),
    saver: (value) => apiPut<Config>("/api/v1/config", value),
  });
  const { value: config, dirty, status, error, update, discard, save } = resource;

  if (!config || status === "loading") return <div className="loader-line" />;

  function submit(event: FormEvent) {
    event.preventDefault();
    void save();
  }

  return <>
    <HelpCallout title="Regras próprias em SecLang">
      Além do OWASP Core Rule Set que já protege todo mundo, você pode escrever suas próprias regras (sintaxe SecLang, compatível com ModSecurity) — elas se somam à proteção padrão, nunca a substituem. Exemplo: <code>{'SecRule REQUEST_URI "@streq /admin-interno" "id:900001,phase:1,deny,status:403"'}</code>
    </HelpCallout>
    <form className="panel settings-panel" onSubmit={submit}>
      <label>Regras customizadas <span className="optional">opcional</span>
        <textarea className="code-textarea" rows={12} spellCheck={false} value={config.customRules ?? ""} onChange={(event) => update({ customRules: event.target.value })} placeholder={'SecRule REQUEST_URI "@streq /admin-interno" "id:900001,phase:1,deny,status:403"'} />
      </label>
      {config.customRulesError ? (
        <div className="notice error"><AlertTriangle size={16} />Suas regras não compilaram no DurtWall: {config.customRulesError} — a proteção padrão continua ativa, só essa regra extra não foi aplicada.</div>
      ) : !dirty && !error && config.customRules ? (
        <div className="notice info">Salvo. Assim que houver um domínio ativo, o DurtWall confirma se compilou em até ~15s.</div>
      ) : null}
      {error && <div className="notice error"><AlertTriangle size={16} />{error}</div>}
      <div className="form-actions">
        <span className="muted">{dirty ? "Alterações não salvas." : "Aplicado ao fleet do DurtWall na próxima sincronização (~15s)."}</span>
        {dirty && <button className="text-button" type="button" onClick={discard}>Descartar</button>}
        <button className="primary-button" type="submit" disabled={status === "saving"}><Save size={16} /> {status === "saving" ? "Salvando..." : "Salvar regras"}</button>
      </div>
    </form>
  </>;
}

function DeceptionTab() {
  const resource = useEditableResource<Config>({
    fetcher: () => apiGet<Config>("/api/v1/config"),
    saver: (value) => apiPut<Config>("/api/v1/config", value),
  });
  const { value: config, dirty, status, error, update, discard, save } = resource;
  const activityResource = usePollingResource(() => apiGet<{ activity: HoneypotHit[]; blockedIps: BlockedIp[]; honeypotMode: string }>("/api/v1/honeypot/activity"), { intervalMs: 20000 });
  useRefreshable(() => void activityResource.refresh());
  const activity = activityResource.data?.activity ?? [];
  const blockedIps = activityResource.data?.blockedIps ?? [];

  const [deceptionTab, setDeceptionTab] = useState<"config" | "activity" | "blocked">("config");
  const [activityPage, setActivityPage] = useState(1);
  const [blockedPage, setBlockedPage] = useState(1);
  const ACTIVITY_PAGE_SIZE = 10;
  const BLOCKED_PAGE_SIZE = 10;

  if (!config || status === "loading") return <div className="loader-line" />;

  const mode = config.honeypotMode ?? "dynamic";
  const template = config.honeypotStaticTemplate ?? { status: 200, body: "" };

  function submit(event: FormEvent) {
    event.preventDefault();
    void save();
  }

  const totalActivityPages = Math.max(1, Math.ceil(activity.length / ACTIVITY_PAGE_SIZE));
  const activitySafePage = Math.min(activityPage, totalActivityPages);
  const pageActivity = activity.slice((activitySafePage - 1) * ACTIVITY_PAGE_SIZE, activitySafePage * ACTIVITY_PAGE_SIZE);

  const totalBlockedPages = Math.max(1, Math.ceil(blockedIps.length / BLOCKED_PAGE_SIZE));
  const blockedSafePage = Math.min(blockedPage, totalBlockedPages);
  const pageBlocked = blockedIps.slice((blockedSafePage - 1) * BLOCKED_PAGE_SIZE, blockedSafePage * BLOCKED_PAGE_SIZE);

  return <>
    <div className="segmented" style={{ marginBottom: 22 }}>
      {(["config", "activity", "blocked"] as const).map((tab) => (
        <button key={tab} type="button" className={deceptionTab === tab ? "selected" : ""} onClick={() => setDeceptionTab(tab)}>
          {tab === "config" ? "Configuração" : tab === "activity" ? "Atividade" : "IPs bloqueados"}
        </button>
      ))}
    </div>
    {deceptionTab === "config" && <>
      <HelpCallout title="Honeypot e bloqueio de IP">
        Toda requisição desviada pro honeypot (paths típicos de varredura: <code>/admin</code>, <code>/.env</code>, <code>/.git</code> etc.) nunca chega no seu upstream real. Em <strong>Dinâmico</strong> a resposta é fabricada a partir dos endpoints reais que o DurtShield já descobriu, usando o mesmo Content-Type e shape JSON; em <strong>Estático</strong> você escreve a resposta na mão. O IP de quem cair no honeypot é marcado como malicioso e bloqueado em requisições reais até o TTL abaixo expirar.
      </HelpCallout>
      <form className="panel settings-panel" onSubmit={submit}>
        <div><span className="field-label">Modo do honeypot</span><div className="segmented">{(["dynamic", "static"] as const).map((value) => <button type="button" key={value} className={mode === value ? "selected" : ""} onClick={() => update({ honeypotMode: value })}>{value === "dynamic" ? "Dinâmico" : "Estático"}</button>)}</div></div>
        {mode === "static" && <>
          <label>Status HTTP da resposta<input type="number" min={100} max={599} value={template.status} onChange={(event) => update({ honeypotStaticTemplate: { ...template, status: Number(event.target.value) || 200 } })} /></label>
          <label>Corpo da resposta (JSON) <span className="optional">opcional</span>
            <textarea className="code-textarea" rows={8} spellCheck={false} value={template.body} onChange={(event) => update({ honeypotStaticTemplate: { ...template, body: event.target.value } })} placeholder='{"error":"not found"}' />
          </label>
        </>}
        <label>Bloqueio de IP após cair no honeypot (segundos)<input type="number" min={300} max={2592000} value={config.ipBlockTtlSeconds ?? 86400} onChange={(event) => update({ ipBlockTtlSeconds: Number(event.target.value) || 86400 })} /><small className="muted">Padrão: 86400 (24h). Mínimo 5 minutos, máximo 30 dias.</small></label>
        <label>Paths liberados (whitelist) <span className="optional">opcional</span>
          <textarea className="code-textarea" rows={6} spellCheck={false} value={config.probeWhitelist ?? ""} onChange={(event) => update({ probeWhitelist: event.target.value })} placeholder={"/admin/health\n/admin/status*"} />
          <small className="muted">Um path por linha. Use pra liberar uma rota legítima da sua aplicação que bateria num marcador de varredura (ex.: um <code>/admin</code> de verdade). Termine com <code>*</code> pra liberar tudo abaixo daquele prefixo.</small>
        </label>
        {error && <div className="notice error"><AlertTriangle size={16} />{error}</div>}
        <div className="form-actions">
          <span className="muted">{dirty ? "Alterações não salvas." : "Aplicado ao fleet do DurtWall na próxima sincronização (~15s)."}</span>
          {dirty && <button className="text-button" type="button" onClick={discard}>Descartar</button>}
          <button className="primary-button" type="submit" disabled={status === "saving"}><Save size={16} /> {status === "saving" ? "Salvando..." : "Salvar"}</button>
        </div>
      </form>
    </>}
    {deceptionTab === "activity" && <>
      <SectionHeading kicker="ATIVIDADE" title="Requisições no honeypot" description="Tudo que os atacantes estão fazendo dentro do seu perímetro simulado." count={`${activity.length} hits`} />
      <div className="panel table-panel">
        <div className="table-head"><span>Evento</span><span>Origem</span><span>Status</span><span>Horário</span></div>
        {activityResource.loading && !activityResource.data ? <div className="loader-line" /> : pageActivity.length ? pageActivity.map((hit) => <div className="table-row" key={`${hit.timestamp}-${hit.method}-${hit.path}`}>
          <div className="event-main"><strong>{hit.reason === "ip_blocked" ? "IP bloqueado" : "Caiu no honeypot"}</strong><code>{hit.method} {hit.path}</code></div>
          <span>{hit.remoteIp}</span>
          <span className="status-code">{hit.status}</span>
          <time>{new Date(hit.timestamp).toLocaleString("pt-BR")}</time>
        </div>) : <EmptyState label="Nenhum hit de honeypot ainda" />}
      </div>
      <Pagination page={activitySafePage} totalPages={totalActivityPages} onChange={setActivityPage} />
    </>}
    {deceptionTab === "blocked" && <>
      <SectionHeading kicker="BLOQUEIOS" title="IPs bloqueados" description="Marcados como malignos por terem caído no honeypot - expiram sozinhos ao fim do TTL." count={`${blockedIps.length} IPs`} />
      <div className="resource-list">
        {activityResource.loading && !activityResource.data ? <div className="loader-line" /> : pageBlocked.length ? pageBlocked.map((entry) => <div className="resource-card" key={entry.ip}>
          <div><strong>{entry.ip}</strong><small>motivo: {entry.reason}</small></div>
          <span className="status-tag shadow">expira em {new Date(entry.expiresAt).toLocaleString("pt-BR")}</span>
        </div>) : <EmptyState label="Nenhum IP bloqueado no momento" />}
      </div>
      <Pagination page={blockedSafePage} totalPages={totalBlockedPages} onChange={setBlockedPage} />
    </>}
  </>;
}

function DomainsTab() {
  const { domains, refreshDomains } = useDashboardShell();
  const [hostname, setHostname] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await apiPost("/api/v1/domains", { hostname: hostname.trim().toLowerCase() });
      setHostname("");
      refreshDomains();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Não foi possível cadastrar o domínio");
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string) {
    setError("");
    try {
      await apiDelete(`/api/v1/domains/${id}`);
      refreshDomains();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Não foi possível remover o domínio");
    }
  }

  return <>
    <HelpCallout title="Como apontar seu domínio">
      Cadastre o domínio abaixo, depois crie um registro <strong>CNAME</strong> na sua zona de DNS apontando pra <code>{EDGE_HOSTNAME}</code>. Com o DNS propagado e o certificado TLS provisionado na camada de borda, o domínio é ativado (hoje a ativação é feita pela equipe do DurtOne).
    </HelpCallout>
    <CollapsibleForm hasData={domains.length > 0} title="Cadastrar domínio" summary={<small className="muted">{domains.length} cadastrado{domains.length === 1 ? "" : "s"}</small>}>
      <form className="inline-form" onSubmit={submit}>
        <label>Domínio<input value={hostname} onChange={(event) => setHostname(event.target.value)} placeholder="app.seudominio.com" required /></label>
        <div>
          <span className="muted">Depois de cadastrar, aponte um registro CNAME desse domínio para</span> <CnameChip />
        </div>
        <div className="form-actions"><span className="muted">A terminação TLS é feita na camada de borda do fleet.</span><button className="primary-button" type="submit" disabled={busy}>{busy ? "Cadastrando..." : "Adicionar domínio"}</button></div>
      </form>
    </CollapsibleForm>
    {error && <div className="notice error"><AlertTriangle size={16} />{error}</div>}
    <div className="resource-list">
      {domains.length ? domains.map((domain) => <div className="resource-card" key={domain.id}>
        <div><strong><Globe size={13} style={{ marginRight: 6, verticalAlign: "-2px" }} />{domain.hostname}</strong><small>{domain.status === "error" && domain.errorMessage ? domain.errorMessage : "CNAME para " + EDGE_HOSTNAME}</small></div>
        <span className={statusClass(domain.status)}>{STATUS_LABEL[domain.status] ?? domain.status}</span>
        <div className="resource-actions">
          <button className="danger-button" onClick={() => void remove(domain.id)}><Trash2 size={13} /> Remover</button>
        </div>
      </div>) : <EmptyState label="Nenhum domínio cadastrado ainda" />}
    </div>
  </>;
}

export default function WafServicePage() {
  const [tab, setTab] = useState<Tab>("config");

  return <div className="content settings-content">
    <ServiceBackLink />
    <SectionHeading kicker="DURTWALL" title="WAF & Domínios" description="Configuração do proxy gerenciado e os domínios que ele protege." />
    <div className="segmented" style={{ marginBottom: 24 }}>
      <button type="button" className={tab === "config" ? "selected" : ""} onClick={() => setTab("config")}>Configuração</button>
      <button type="button" className={tab === "rules" ? "selected" : ""} onClick={() => setTab("rules")}>Regras</button>
      <button type="button" className={tab === "deception" ? "selected" : ""} onClick={() => setTab("deception")}>Decepção</button>
      <button type="button" className={tab === "domains" ? "selected" : ""} onClick={() => setTab("domains")}>Domínios</button>
    </div>
    {tab === "config" ? <WafConfigTab /> : tab === "rules" ? <RulesTab /> : tab === "deception" ? <DeceptionTab /> : <DomainsTab />}
  </div>;
}
