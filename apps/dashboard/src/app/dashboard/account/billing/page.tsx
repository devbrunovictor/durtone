"use client";

import { useState } from "react";
import { AlertTriangle, CreditCard } from "lucide-react";
import { apiGet, apiPost } from "@/lib/api/client";
import { usePollingResource } from "@/hooks/use-polling-resource";
import { useRefreshable } from "@/hooks/use-refreshable";
import { EmptyState, HelpCallout, SectionHeading } from "@/components/dashboard-ui";

type Plan = { id: string; label: string; available: boolean };
type Subscription = { plan: string | null; status: string; provider: string | null; currentPeriodEnd: string | null };

const STATUS_LABEL: Record<string, string> = {
  none: "Sem assinatura",
  pending: "Pagamento pendente",
  trialing: "Em teste",
  active: "Ativa",
  canceled: "Cancelada",
  unknown: "Status desconhecido",
};

export default function BillingSettingsPage() {
  const plansResource = usePollingResource(() => apiGet<{ plans: Plan[] }>("/api/v1/billing/plans"), { intervalMs: 60_000 });
  const subscriptionResource = usePollingResource(() => apiGet<Subscription>("/api/v1/billing/subscription"), { intervalMs: 15_000 });
  useRefreshable(() => { void plansResource.refresh(); void subscriptionResource.refresh(); });
  const plans = plansResource.data?.plans ?? [];
  const subscription = subscriptionResource.data;
  const [checkingOutPlan, setCheckingOutPlan] = useState<string | null>(null);
  const [error, setError] = useState("");

  async function subscribe(planId: string) {
    setCheckingOutPlan(planId);
    setError("");
    try {
      const { url } = await apiPost<{ url: string }>("/api/v1/billing/checkout", { plan: planId });
      window.location.assign(url);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Não foi possível iniciar o checkout");
      setCheckingOutPlan(null);
    }
  }

  return <div className="content settings-content">
    <SectionHeading kicker="WORKSPACE" title="Cobrança" description="Plano do workspace e pagamento via PIX (AbacatePay)." />
    {subscription && <div className="panel settings-panel" style={{ marginBottom: 24 }}>
      <div><span className="field-label">Plano atual</span><p style={{ margin: "4px 0 0" }}>{subscription.plan ? subscription.plan[0]?.toUpperCase() + subscription.plan.slice(1) : "Nenhum"} · {STATUS_LABEL[subscription.status] ?? subscription.status}</p></div>
      {subscription.currentPeriodEnd && <div><span className="field-label">Renova em</span><p style={{ margin: "4px 0 0" }}>{new Date(subscription.currentPeriodEnd).toLocaleDateString("pt-BR")}</p></div>}
    </div>}
    <HelpCallout title="Como funciona">
      Assinar redireciona para uma página de pagamento PIX hospedada pela AbacatePay. Assim que o pagamento for confirmado, o plano do workspace é atualizado automaticamente aqui.
    </HelpCallout>
    {error && <div className="notice error"><AlertTriangle size={16} />{error}</div>}
    <div className="resource-list">
      {plansResource.loading && !plansResource.data ? <div className="loader-line" /> : plans.length ? plans.map((plan) => <div className="resource-card" key={plan.id}>
        <div><strong><CreditCard size={13} style={{ marginRight: 6, verticalAlign: "-2px" }} />{plan.label}</strong>{!plan.available && <small>Ainda não configurado neste ambiente</small>}</div>
        <div className="resource-actions">
          <button className="primary-button" onClick={() => void subscribe(plan.id)} disabled={!plan.available || checkingOutPlan === plan.id}>{checkingOutPlan === plan.id ? "Redirecionando..." : subscription?.plan === plan.id && subscription.status === "active" ? "Plano atual" : `Assinar ${plan.label}`}</button>
        </div>
      </div>) : <EmptyState label="Nenhum plano disponível" />}
    </div>
  </div>;
}
