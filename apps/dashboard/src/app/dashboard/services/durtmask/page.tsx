"use client";

import { FormEvent, useState } from "react";
import { Check, EyeOff, Globe, Save, ShieldCheck, Zap } from "lucide-react";
import { apiGet, apiPost, apiPut } from "@/lib/api/client";
import { notify } from "@/lib/toast-bus";
import { usePollingResource } from "@/hooks/use-polling-resource";
import { useRefreshable } from "@/hooks/use-refreshable";
import { useDashboardShell } from "@/components/dashboard-shell-context";
import { CollapsibleForm, EmptyState, HelpCallout, SectionHeading, ServiceBackLink } from "@/components/dashboard-ui";

type AnonymizeResponse = {
  result: unknown;
  stats: { piiDetected: number; categories: string[]; mode: string };
  warnings?: string[];
};

type ProxyConfig = {
  enabled: boolean;
  regions: string[];
  currentRegion: string;
  egressIp: string;
  egressIpv6: string;
  bandwidthUsed: number;
  bandwidthLimit: number;
  activeConnections: number;
  upstream: string;
  provider: string;
  providerHost: string;
  providerPort: number;
  providerUsername: string;
  providerPassword: string;
  lastVerifiedEgressIp: string;
  lastVerifiedAt: string | null;
};

type DarkWebFeedStatus = {
  configured: boolean;
  feedUrl: string | null;
  lastPollAt: string | null;
  pollError: string | null;
  pollIntervalMs: number;
  entries: number;
};

type LeaksResponse = {
  leaks: LeakEntry[];
  feed: DarkWebFeedStatus;
};

type LeakEntry = {
  id: string;
  source: string;
  severity: "critical" | "high" | "medium" | "low";
  title: string;
  description: string;
  dataTypes: string[];
  firstSeenAt: string;
  status: "new" | "investigating" | "resolved" | "false_positive";
  matchedDomains: string[];
  matchedEmails: string[];
};

const SEVERITY_LABEL: Record<string, string> = { critical: "Crítico", high: "Alto", medium: "Médio", low: "Baixo" };
const SEVERITY_CLASS: Record<string, string> = { critical: "status-tag shadow", high: "status-tag shadow", medium: "status-tag", low: "status-tag documented" };
const STATUS_LABEL: Record<string, string> = { new: "Novo", investigating: "Investigando", resolved: "Resolvido", false_positive: "Falso positivo" };

type Tab = "traffic" | "anonymize" | "monitor";

// ─── Aba 1: Tráfego anônimo (proxy) ──────────────────────────────────────

function TrafficTab() {
  const resource = usePollingResource<ProxyConfig>(() => apiGet<ProxyConfig>("/api/v1/durtmask/proxy"), { intervalMs: 30000 });
  useRefreshable(() => void resource.refresh());
  const [saving, setSaving] = useState(false);
  const [providerHost, setProviderHost] = useState("");
  const [providerPort, setProviderPort] = useState("");
  const [providerUsername, setProviderUsername] = useState("");
  const [providerPassword, setProviderPassword] = useState("");
  const [providerKind, setProviderKind] = useState<string>("brightdata");
  const config = resource.data;
  const [initialized, setInitialized] = useState(false);

  // Sync form fields from config on first load
  if (config && !initialized) {
    setProviderHost(config.providerHost ?? "");
    setProviderPort(config.providerPort ? String(config.providerPort) : "");
    setProviderUsername(config.providerUsername ?? "");
    setProviderPassword(config.providerPassword ?? "");
    setProviderKind(config.provider || "brightdata");
    setInitialized(true);
  }

  async function toggle() {
    if (!config) return;
    setSaving(true);
    try {
      await apiPut<ProxyConfig>("/api/v1/durtmask/proxy", { enabled: !config.enabled });
      void resource.refresh();
      notify(config.enabled ? "Proxy desativado" : "Proxy ativado", "success");
    } catch (err) {
      notify(err instanceof Error ? err.message : "Falha ao atualizar o proxy", "error");
    } finally {
      setSaving(false);
    }
  }

  async function testConnection() {
    if (!config) return;
    setSaving(true);
    try {
      const result = await apiPost<{ success: boolean; egressIp: string; latencyMs: number; error?: string }>("/api/v1/durtmask/proxy/test");
      if (result.success) {
        void resource.refresh();
        notify(`Conexão OK — IP de egresso: ${result.egressIp} (${result.latencyMs}ms)`, "success");
      } else {
        notify(result.error ?? "Falha no teste de conexão", "error");
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : "Falha no teste de conexão", "error");
    } finally {
      setSaving(false);
    }
  }

  async function saveProvider() {
    if (!config) return;
    setSaving(true);
    try {
      const payload: Record<string, unknown> = {
        provider: providerKind,
        providerHost,
        providerPort: providerPort ? Number(providerPort) : 0,
        providerUsername,
      };
      if (providerPassword && providerPassword !== "••••••••") {
        payload.providerPassword = providerPassword;
      }
      await apiPut<ProxyConfig>("/api/v1/durtmask/proxy", payload);
      void resource.refresh();
      notify("Configuração do provedor salva", "success");
    } catch (err) {
      notify(err instanceof Error ? err.message : "Falha ao salvar provedor", "error");
    } finally {
      setSaving(false);
    }
  }

  async function setRegion(region: string) {
    if (!config) return;
    setSaving(true);
    try {
      await apiPut<ProxyConfig>("/api/v1/durtmask/proxy", { currentRegion: region });
      void resource.refresh();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Falha ao trocar a região", "error");
    } finally {
      setSaving(false);
    }
  }

  const gbUsed = config ? (config.bandwidthUsed / (1024 ** 3)).toFixed(2) : "0";
  const gbLimit = config ? (config.bandwidthLimit / (1024 ** 3)).toFixed(0) : "10";
  const verifiedIp = config?.lastVerifiedEgressIp || config?.egressIp;
  const providerLabel = config?.provider === "brightdata" ? "BrightData" : config?.provider === "wireguard" ? "WireGuard" : config?.provider === "none" || !config?.provider ? "Não configurado" : config.provider;

  if (resource.loading && !config) return <div className="loader-line" />;
  if (!config) return <EmptyState label="Não foi possível carregar a configuração do proxy" />;

  return <>
    <HelpCallout title="Tráfego anônimo (proxy gerenciado)">
      Roteie o tráfego da sua empresa por um IP de egresso em outra região, ocultando o endereço real em pesquisas de mercado, acesso a serviços externos e testes. Também pode ser ativado no <strong>DurtWall</strong> para que o tráfego do seu site saia de um IP diferente (Modo Anônimo).
    </HelpCallout>
    <CollapsibleForm hasData={config.enabled} title="Configuração do tráfego anônimo" summary={<small className="muted">{config.enabled ? `Ativo · egresso ${verifiedIp}` : "Desativado"}</small>}>
      <div className="panel settings-panel">
        <div className="metric-grid" style={{ gridTemplateColumns: "repeat(4, 1fr)", marginBottom: 0 }}>
          <MetricInline label="Proxy" value={config.enabled ? "Ativo" : "Desligado"} icon={Globe} accent={config.enabled ? "teal" : "coral"} />
          <MetricInline label="Egresso" value={config.currentRegion} icon={ShieldCheck} accent="mint" />
          <MetricInline label="Tráfego" value={`${gbUsed} / ${gbLimit} GB`} icon={Zap} accent="yellow" />
          <MetricInline label="Conexões" value={`${config.activeConnections} ativas`} icon={Globe} accent="teal" />
        </div>
        <div className="form-actions" style={{ border: 0 }}>
          <span className="muted">
            IP verificado: <code>{verifiedIp}</code>
            {config.lastVerifiedAt ? ` (${new Date(config.lastVerifiedAt).toLocaleString("pt-BR")})` : ""}
            {" · "}Provedor: <strong>{providerLabel}</strong>
            {config.providerHost ? ` · ${config.providerHost}:${config.providerPort}` : ""}
          </span>
          <button className="primary-button" type="button" onClick={() => void testConnection()} disabled={saving}>
            {saving ? "Testando..." : "Testar conexão"}
          </button>
          <button className={`primary-button ${config.enabled ? "danger-ghost" : ""}`} type="button" onClick={() => void toggle()} disabled={saving}>
            {config.enabled ? "Desativar proxy" : "Ativar proxy anônimo"}
          </button>
        </div>
        <div><span className="field-label">Região de saída</span><div className="segmented">{config.regions.map((region) => <button type="button" key={region} className={config.currentRegion === region ? "selected" : ""} onClick={() => void setRegion(region)} disabled={saving}>{region}</button>)}</div></div>

        {/* ── Configuração do provedor ── */}
        <div style={{ marginTop: 18, borderTop: "1px solid var(--border)", paddingTop: 16 }}>
          <span className="field-label">Provedor de proxy</span>
          <div className="segmented" style={{ marginBottom: 12 }}>
            {(["brightdata", "wireguard", "none"] as const).map((kind) => (
              <button type="button" key={kind} className={providerKind === kind ? "selected" : ""} onClick={() => setProviderKind(kind)}>
                {kind === "brightdata" ? "BrightData" : kind === "wireguard" ? "WireGuard" : "Nenhum"}
              </button>
            ))}
          </div>
          {providerKind !== "none" && <>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 120px", gap: 10 }}>
              <label>Host do proxy<input type="text" value={providerHost} onChange={(e) => setProviderHost(e.target.value)} placeholder={providerKind === "brightdata" ? "brd.superproxy.io" : "10.0.0.1"} /></label>
              <label>Porta<input type="number" value={providerPort} onChange={(e) => setProviderPort(e.target.value)} placeholder="22225" /></label>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginTop: 10 }}>
              <label>Usuário<input type="text" value={providerUsername} onChange={(e) => setProviderUsername(e.target.value)} placeholder="usuário (opcional)" /></label>
              <label>Senha<input type="password" value={providerPassword} onChange={(e) => setProviderPassword(e.target.value)} placeholder={config.providerPassword ? "•••••••• (preenchido)" : "senha (opcional)"} /></label>
            </div>
            <div className="form-actions" style={{ border: 0, marginTop: 12 }}>
              <button className="primary-button" type="button" onClick={() => void saveProvider()} disabled={saving}>
                <Save size={14} /> {saving ? "Salvando..." : "Salvar provedor"}
              </button>
            </div>
          </>}
        </div>

        <p className="muted" style={{ fontSize: 12, marginTop: 14 }}>
          <Check size={12} style={{ verticalAlign: -2 }} /> Integração DurtWall: o tráfego do seu domínio pode sair por este proxy (Modo Anônimo no WAF).
        </p>
      </div>
    </CollapsibleForm>
  </>;
}

function MetricInline({ label, value, icon: Icon, accent }: { label: string; value: string; icon: typeof Globe; accent: string }) {
  return <div className={`metric-card ${accent}`}><div className="metric-icon"><Icon size={17} /></div><span>{label}</span><strong style={{ fontSize: 15 }}>{value}</strong><small>&nbsp;</small></div>;
}

// ─── Aba 2: Anonimização (data masking) ──────────────────────────────────

function AnonymizeTab() {
  const [input, setInput] = useState("");
  const [mode, setMode] = useState<"mask" | "fake" | "redact">("fake");
  const [inputIsJson, setInputIsJson] = useState(false);
  const [result, setResult] = useState<AnonymizeResponse | null>(null);
  const [saving, setSaving] = useState(false);

  function tryParseJson(value: string): boolean {
    try { JSON.parse(value); return true; } catch { return false; }
  }

  function onInputChange(value: string) {
    setInput(value);
    setInputIsJson(tryParseJson(value));
  }

  async function run(event: FormEvent) {
    event.preventDefault();
    if (!input.trim()) return;
    setSaving(true);
    try {
      const payload: Record<string, unknown> = inputIsJson ? { json: JSON.parse(input), mode } : { text: input, mode };
      const data = await apiPost<AnonymizeResponse>("/api/v1/durtmask/anonymize", payload);
      setResult(data);
      if (data.warnings?.length) notify(data.warnings[0], "info");
    } catch (err) {
      notify(err instanceof Error ? err.message : "Falha ao anonimizar", "error");
    } finally {
      setSaving(false);
    }
  }

  const categoriesLabel = result?.stats.categories.length
    ? result.stats.categories.map((c) => c.toUpperCase()).join(", ")
    : "nenhum";

  return <>
    <HelpCallout title="Anonimização de dados (Data Masking)">
      Detecta e substitui PII (CPF, CNPJ, e-mail, telefone, nome, IP, CEP, RG) antes de usar dados em testes, análises ou IAs — em conformidade com a LGPD. Use <strong>Fake</strong> (dados fictícios realistas), <strong>Mask</strong> (mascaramento parcial) ou <strong>Redact</strong> (remoção). A mesma API pode anonimizar logs do DurtShield.
    </HelpCallout>
    <CollapsibleForm hasData={Boolean(result)} title="Testar anonimização" summary={<small className="muted">{result ? `Último teste: ${result.stats.piiDetected} PII (${categoriesLabel})` : "Nenhum teste ainda"}</small>}>
      <form className="panel settings-panel" onSubmit={run}>
        <label>Dados de entrada <span className="optional">texto ou JSON</span>
          <textarea className="code-textarea" rows={8} spellCheck={false} value={input} onChange={(event) => onInputChange(event.target.value)} placeholder={'{"nome":"Maria Souza","cpf":"529.982.247-25","email":"maria@empresa.com.br","telefone":"(11) 98765-4321"}'} />
        </label>
        <div><span className="field-label">Modo de anonimização</span><div className="segmented">{(["fake", "mask", "redact"] as const).map((m) => <button type="button" key={m} className={mode === m ? "selected" : ""} onClick={() => setMode(m)}>{m === "fake" ? "Dados fictícios" : m === "mask" ? "Mascarar" : "Remover"}</button>)}</div></div>
        <div className="form-actions">
          <span className="muted">{result ? `PII detectado: ${result.stats.piiDetected} (${categoriesLabel})` : "Nenhum dado enviado ainda."}</span>
          <button className="primary-button" type="submit" disabled={saving || !input.trim()}><EyeOff size={16} /> {saving ? "Anonimizando..." : "Anonimizar"}</button>
        </div>
      </form>
      {result ? (
        <div className="panel table-panel" style={{ marginTop: 14 }}>
          <div className="table-head"><span>Resultado ({result.stats.mode})</span></div>
          <pre className="code-textarea" style={{ margin: 0, border: 0, borderRadius: 0 }}>{typeof result.result === "string" ? result.result : JSON.stringify(result.result, null, 2)}</pre>
        </div>
      ) : null}
    </CollapsibleForm>
  </>;
}

// ─── Aba 3: Monitor de privacidade (dark web) ────────────────────────────

function MonitorTab() {
  const resource = usePollingResource<LeaksResponse>(() => apiGet<LeaksResponse>("/api/v1/durtmask/leaks"), { intervalMs: 60000 });
  useRefreshable(() => void resource.refresh());
  const leaks = resource.data?.leaks ?? [];
  const feed = resource.data?.feed;

  const feedLabel = feed?.configured
    ? `Feed: ${feed.feedUrl?.substring(0, 40)}… (último poll: ${feed.lastPollAt ? new Date(feed.lastPollAt).toLocaleString("pt-BR") : "nunca"})`
    : "Nenhum feed configurado (DARKWEB_FEED_URL) — mostrando vazamentos de demonstração.";

  return <>
    <HelpCallout title="Monitor de privacidade">
      Varre a dark web e feeds de inteligência de ameaças em busca de dados da sua empresa. Quando um vazamento é encontrado, um alerta é criado com origem, gravidade e tipos de dado expostos.
    </HelpCallout>
    <p className="muted" style={{ fontSize: 12, marginBottom: 12 }}>{feedLabel}{feed?.pollError ? ` · Erro no último poll: ${feed.pollError}` : ""}</p>
    <div className="panel table-panel">
      <div className="table-head"><span>Vazamento</span><span>Origem</span><span>Gravidade</span><span>Dados</span><span>Status</span></div>
      {resource.loading && !resource.data ? <div className="loader-line" /> : leaks.length ? leaks.map((leak) => <div className="table-row" key={leak.id}>
        <div className="event-main"><strong>{leak.title}</strong><code>{new Date(leak.firstSeenAt).toLocaleString("pt-BR")}</code><small>{leak.description}</small></div>
        <span><code>{leak.source}</code></span>
        <span className={SEVERITY_CLASS[leak.severity]}>{SEVERITY_LABEL[leak.severity]}</span>
        <span>{leak.dataTypes.map((type) => <code key={type} className="mk-chip">{type}</code>)}</span>
        <span className="status-tag">{STATUS_LABEL[leak.status]}</span>
      </div>) : <EmptyState label="Nenhum vazamento encontrado" />}
    </div>
  </>;
}

// ─── Página ──────────────────────────────────────────────────────────────

export default function DurtMaskSettingsPage() {
  const [tab, setTab] = useState<Tab>("traffic");

  return <div className="content">
    <ServiceBackLink />
    <SectionHeading kicker="DURTMASK" title="Privacidade corporativa" description="Configure o tráfego anônimo, a anonimização de dados e o monitor de vazamentos na dark web." />
    <div className="tabbar" role="tablist">
      <button role="tab" aria-selected={tab === "traffic"} className={tab === "traffic" ? "active" : ""} onClick={() => setTab("traffic")}>Tráfego anônimo</button>
      <button role="tab" aria-selected={tab === "anonymize"} className={tab === "anonymize" ? "active" : ""} onClick={() => setTab("anonymize")}>Anonimização</button>
      <button role="tab" aria-selected={tab === "monitor"} className={tab === "monitor" ? "active" : ""} onClick={() => setTab("monitor")}>Monitor</button>
    </div>
    <div style={{ marginTop: 22 }}>
      {tab === "traffic" ? <TrafficTab /> : tab === "anonymize" ? <AnonymizeTab /> : <MonitorTab />}
    </div>
  </div>;
}
