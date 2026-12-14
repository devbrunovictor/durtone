"use client";

import Link from "next/link";
import { AlertTriangle, ArrowUpRight, Check, Globe, ShieldAlert, Zap } from "lucide-react";
import { apiGet } from "@/lib/api/client";
import { usePollingResource } from "@/hooks/use-polling-resource";
import { useRefreshable } from "@/hooks/use-refreshable";
import { useDashboardShell } from "@/components/dashboard-shell-context";
import { EmptyState, Metric, SectionHeading } from "@/components/dashboard-ui";

type ProxyConfig = {
  enabled: boolean;
  currentRegion: string;
  egressIp: string;
  bandwidthUsed: number;
  bandwidthLimit: number;
  activeConnections: number;
  provider: string;
  lastVerifiedEgressIp: string;
  lastVerifiedAt: string | null;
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

type DarkWebFeedStatus = {
  configured: boolean;
  feedUrl: string | null;
  lastPollAt: string | null;
  pollError: string | null;
  entries: number;
};

const SEVERITY_LABEL: Record<string, string> = { critical: "Crítico", high: "Alto", medium: "Médio", low: "Baixo" };
const SEVERITY_CLASS: Record<string, string> = { critical: "status-tag shadow", high: "status-tag shadow", medium: "status-tag", low: "status-tag documented" };
const STATUS_LABEL: Record<string, string> = { new: "Novo", investigating: "Investigando", resolved: "Resolvido", false_positive: "Falso positivo" };

export default function DurtMaskOverviewPage() {
  const { refreshIntervals } = useDashboardShell();
  const proxyResource = usePollingResource<ProxyConfig>(() => apiGet<ProxyConfig>("/api/v1/durtmask/proxy"), { intervalMs: refreshIntervals.stats });
  const leaksResource = usePollingResource<{ leaks: LeakEntry[]; feed: DarkWebFeedStatus }>(() => apiGet<{ leaks: LeakEntry[]; feed: DarkWebFeedStatus }>("/api/v1/durtmask/leaks"), { intervalMs: 60000 });
  useRefreshable(() => { void proxyResource.refresh(); void leaksResource.refresh(); });

  const proxy = proxyResource.data;
  const leaks = leaksResource.data?.leaks ?? [];
  const feed = leaksResource.data?.feed;

  const newLeaks = leaks.filter((l) => l.status === "new").length;
  const criticalLeaks = leaks.filter((l) => l.severity === "critical" || l.severity === "high").length;
  const gbUsed = proxy ? (proxy.bandwidthUsed / (1024 ** 3)).toFixed(2) : "0";
  const gbLimit = proxy ? (proxy.bandwidthLimit / (1024 ** 3)).toFixed(0) : "10";
  const verifiedIp = proxy?.lastVerifiedEgressIp || proxy?.egressIp || "—";

  return <div className="content">
    <SectionHeading
      kicker="DURTMASK"
      title="Privacidade corporativa"
      description="Visão geral do tráfego anônimo, da anonimização de dados e dos vazamentos encontrados na dark web."
      actions={<Link className="primary-button" href="/dashboard/services/durtmask" style={{ textDecoration: "none" }}>Configurar <ArrowUpRight size={15} /></Link>}
    />

    <div className="metric-grid">
      <Metric label="Proxy" value={proxy?.enabled ? 1 : 0} delta={proxy?.enabled ? "Tráfego anônimo ativo" : "Desativado"} icon={Globe} accent={proxy?.enabled ? "teal" : "coral"} />
      <Metric label="Egresso" value={0} delta={verifiedIp} icon={ShieldAlert} accent="mint" />
      <Metric label="Vazamentos" value={leaks.length} delta={`${newLeaks} novos · ${criticalLeaks} críticos`} icon={AlertTriangle} accent={criticalLeaks ? "coral" : "mint"} />
      <Metric label="Tráfego" value={proxy ? Math.floor(proxy.bandwidthUsed / (1024 ** 2)) : 0} delta={`${gbUsed} GB de ${gbLimit} GB`} icon={Zap} accent="yellow" />
    </div>

    <div className="section-heading">
      <div><span className="section-kicker">CRUZAMENTO</span><h3>Vazamentos × superfície da empresa</h3></div>
      {leaks.length > 0 && <Link className="text-button" href="/dashboard/services/durtmask">Configurar monitor <ArrowUpRight size={14} /></Link>}
    </div>
    <div className="panel table-panel">
      <div className="table-head"><span>Vazamento</span><span>Dados expostos</span><span>Domínios afetados</span><span>Gravidade</span><span>Status</span></div>
      {leaksResource.loading && !leaksResource.data ? <div className="loader-line" /> : leaks.length ? leaks.slice(0, 8).map((leak) => (
        <div className="table-row" key={leak.id}>
          <div className="event-main"><strong>{leak.title}</strong><code>{leak.source} · {new Date(leak.firstSeenAt).toLocaleString("pt-BR")}</code></div>
          <span>{leak.dataTypes.map((type) => <code key={type} className="mk-chip">{type}</code>)}</span>
          <span>{leak.matchedDomains.length ? leak.matchedDomains.map((domain) => <code key={domain}>{domain}</code>) : <span className="muted">—</span>}</span>
          <span className={SEVERITY_CLASS[leak.severity]}>{SEVERITY_LABEL[leak.severity]}</span>
          <span className="status-tag">{STATUS_LABEL[leak.status]}</span>
        </div>
      )) : <EmptyState label={feed?.configured ? "Nenhum vazamento detectado — o monitor está ativo e varrendo a dark web" : "Nenhum vazamento encontrado — configure DARKWEB_FEED_URL para monitoramento real"} />}
    </div>
    <p className="muted" style={{ fontSize: 12, marginTop: 10 }}>
      {feed?.configured
        ? `Feed de inteligência ativo · ${feed.entries} registros · último poll ${feed.lastPollAt ? new Date(feed.lastPollAt).toLocaleString("pt-BR") : "nunca"}`
        : "Nenhum feed configurado — configure DARKWEB_FEED_URL no .env da API para monitoramento real da dark web."}
      {feed?.pollError ? ` · Erro: ${feed.pollError}` : ""}
    </p>

    <div className="section-heading" style={{ marginTop: 26 }}>
      <div><span className="section-kicker">ANONIMIZAÇÃO</span><h3>Data masking para testes, análises e IAs</h3></div>
      <Link className="text-button" href="/dashboard/services/durtmask">Abrir anonimização <ArrowUpRight size={14} /></Link>
    </div>
    <div className="panel settings-panel">
      <p className="muted" style={{ margin: 0 }}>
        <Check size={13} style={{ verticalAlign: -2 }} /> Detecta e substitui PII (CPF, CNPJ, e-mail, telefone, nome, IP, CEP, RG) antes de dados irem para testes, análises ou IAs — LGPD. A mesma API pode anonimizar logs do DurtShield.
        {proxy?.provider !== "none" && proxy?.provider ? <><br /><Check size={13} style={{ verticalAlign: -2 }} /> Tráfego anônimo via <strong>{proxy.provider}</strong>{proxy?.currentRegion ? ` · região ${proxy.currentRegion}` : ""}.</> : null}
      </p>
    </div>
  </div>;
}
