"use client";

import Link from "next/link";
import { AlertTriangle, ArrowUpRight, Shield, Terminal } from "lucide-react";
import { apiGet } from "@/lib/api/client";
import { usePollingResource } from "@/hooks/use-polling-resource";
import { useRefreshable } from "@/hooks/use-refreshable";
import { useDashboardShell } from "@/components/dashboard-shell-context";
import { EmptyState, Metric, SectionHeading } from "@/components/dashboard-ui";

type WafStats = { totalRequests: number; blockedRequests: number; discoveredEndpoints: number; shadowApis: number; mode?: string };
type HoneypotHit = { method: string; path: string; status: number; remoteIp: string | null; reason: string | null; timestamp: string };
type BlockedIp = { ip: string; reason: string; expiresAt: string };

export default function WafPage() {
  const { stats, refreshIntervals } = useDashboardShell();
  const activityResource = usePollingResource(() => apiGet<{ activity: HoneypotHit[]; blockedIps: BlockedIp[]; honeypotMode: string }>("/api/v1/honeypot/activity"), { intervalMs: refreshIntervals.stats });
  useRefreshable(() => void activityResource.refresh());
  const activity = activityResource.data?.activity ?? [];
  const blockedIps = activityResource.data?.blockedIps ?? [];

  return <div className="content">
    <SectionHeading
      kicker="DURTWALL"
      title="WAF e honeypot"
      description="Tráfego inspecionado, ameaças bloqueadas e atividade de decepção no seu perímetro."
      actions={<Link className="primary-button" href="/dashboard/services/waf" style={{ textDecoration: "none" }}>Configurar <ArrowUpRight size={15} /></Link>}
    />
    <div className="metric-grid">
      <Metric label="Requisições" value={stats.totalRequests} delta="inspecionadas" icon={Terminal} />
      <Metric label="Bloqueios WAF" value={stats.blockedRequests} delta={stats.mode === "block" ? "modo bloqueio" : "modo monitor"} icon={Shield} accent="coral" />
      <Metric label="Hits honeypot" value={activity.length} delta="varreduras capturadas" icon={AlertTriangle} accent="yellow" />
      <Metric label="IPs bloqueados" value={blockedIps.length} delta="expiração automática" icon={Shield} accent="mint" />
    </div>
    <div className="section-heading">
      <div><span className="section-kicker">DECEPÇÃO</span><h3>Atividade recente do honeypot</h3></div>
      <Link className="text-button" href="/dashboard/services/waf">Ver detalhes <ArrowUpRight size={14} /></Link>
    </div>
    <div className="panel table-panel">
      <div className="table-head"><span>Evento</span><span>Origem</span><span>Status</span><span>Horário</span></div>
      {activityResource.loading && !activityResource.data ? <div className="loader-line" /> : activity.slice(0, 10).length ? activity.slice(0, 10).map((hit) => <div className="table-row" key={`${hit.timestamp}-${hit.method}-${hit.path}`}>
        <div className="event-main"><strong>{hit.reason === "ip_blocked" ? "IP bloqueado" : "Caiu no honeypot"}</strong><code>{hit.method} {hit.path}</code></div>
        <span>{hit.remoteIp}</span>
        <span className="status-code">{hit.status}</span>
        <time>{new Date(hit.timestamp).toLocaleString("pt-BR")}</time>
      </div>) : <EmptyState label="Nenhuma atividade de honeypot ainda" />}
    </div>
  </div>;
}
