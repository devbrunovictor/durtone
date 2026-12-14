"use client";

import Link from "next/link";
import { ArrowUpRight, KeyRound, ShieldOff, UserCog, Users } from "lucide-react";
import { apiGet } from "@/lib/api/client";
import { usePollingResource } from "@/hooks/use-polling-resource";
import { useRefreshable } from "@/hooks/use-refreshable";
import { useDashboardShell } from "@/components/dashboard-shell-context";
import { EmptyState, Metric, SectionHeading } from "@/components/dashboard-ui";

type Identity = { id: string; providerId: string; providerKind: string; externalId: string; name: string; kind: string; status: "active" | "suspended" | "inactive"; permissions: string[]; ipAddresses: string[]; riskScore: number; lastSeenAt: string | null; credentials?: Array<{ id: string; kind: string; status: string }> };

const IDENTITY_KIND_LABEL: Record<string, string> = { human: "Humana", "service-account": "Conta de serviço", bot: "Bot" };

function riskTagClass(score: number) {
  if (score >= 70) return "status-tag shadow";
  if (score >= 40) return "status-tag pending";
  return "status-tag documented";
}

export default function ItdrPage() {
  const { refreshIntervals } = useDashboardShell();
  const identitiesResource = usePollingResource(() => apiGet<{ identities: Identity[] }>("/api/v1/itdr/identities"), { intervalMs: refreshIntervals.itdr });
  useRefreshable(() => void identitiesResource.refresh());
  const identities = identitiesResource.data?.identities ?? [];

  const highRisk = identities.filter((identity) => identity.riskScore >= 70).length;
  const stale = identities.filter((identity) => identity.lastSeenAt && Date.now() - Date.parse(identity.lastSeenAt) > 30 * 24 * 60 * 60 * 1000).length;
  const active = identities.filter((identity) => identity.status === "active").length;

  return <div className="content">
    <SectionHeading
      kicker="DURTSCOPE"
      title="ITDR e identidades"
      description="Inventário de identidades, risco e higiene - conecte um provedor para começar."
      actions={<Link className="primary-button" href="/dashboard/services/itdr" style={{ textDecoration: "none" }}>Configurar <ArrowUpRight size={15} /></Link>}
    />
    <div className="metric-grid">
      <Metric label="Identidades" value={identities.length} delta="no inventário" icon={Users} />
      <Metric label="Ativas" value={active} delta="contas ativas" icon={KeyRound} accent="mint" />
      <Metric label="Alto risco" value={highRisk} delta="requer atenção" icon={ShieldOff} accent="coral" />
      <Metric label="Inativas (stale)" value={stale} delta="30+ dias" icon={UserCog} accent="yellow" />
    </div>
    <div className="section-heading">
      <div><span className="section-kicker">INVENTÁRIO</span><h3>Identidades</h3></div>
      <Link className="text-button" href="/dashboard/services/itdr">Ver detalhes <ArrowUpRight size={14} /></Link>
    </div>
    <div className="panel table-panel">
      <div className="table-head"><span>Identidade</span><span>Tipo</span><span>Risco</span><span>Status</span><span>Última atividade</span></div>
      {identitiesResource.loading && !identitiesResource.data ? <div className="loader-line" /> : identities.slice(0, 20).length ? identities.slice(0, 20).map((identity) => <div className="table-row" key={identity.id}>
        <div className="event-main"><strong>{identity.name}</strong><code>{identity.providerKind}</code></div>
        <span>{IDENTITY_KIND_LABEL[identity.kind] ?? identity.kind}</span>
        <span className={riskTagClass(identity.riskScore)}>{identity.riskScore}</span>
        <span className="status-tag">{identity.status}</span>
        <time>{identity.lastSeenAt ? new Date(identity.lastSeenAt).toLocaleDateString("pt-BR") : "—"}</time>
      </div>) : <EmptyState label="Nenhuma identidade - conecte um provedor de identidade" />}
    </div>
  </div>;
}
