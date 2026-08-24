"use client";

import { FormEvent, useState } from "react";
import { AlertTriangle, KeyRound, Plus, ShieldOff, Trash2, Users } from "lucide-react";
import { apiDelete, apiGet, apiPost, apiPut } from "@/lib/api/client";
import { usePollingResource } from "@/hooks/use-polling-resource";
import { useRefreshable } from "@/hooks/use-refreshable";
import { notify } from "@/lib/toast-bus";
import { useDashboardShell } from "@/components/dashboard-shell-context";
import { CollapsibleForm, EmptyState, HelpCallout, SectionHeading, ServiceBackLink, StatusTag } from "@/components/dashboard-ui";

type IdentityProvider = { id: string; kind: string; displayName: string; baseUrl: string | null; realmOrTenant: string | null; region: string | null; clientId: string | null; enabled: boolean; status: "healthy" | "error" | "unknown"; lastError: string | null };
type Kind = "keycloak" | "okta" | "aws" | "google";
type Tab = "providers" | "identities";

type IdentityCredential = { id: string; kind: string; externalId: string; status: string; createdExternallyAt: string | null };
type Identity = { id: string; providerId: string; providerKind: string; externalId: string; name: string; kind: string; status: "active" | "suspended" | "inactive"; permissions: string[]; ipAddresses: string[]; riskScore: number; lastSeenAt: string | null; credentials?: IdentityCredential[] };

const IDENTITY_KIND_LABEL: Record<string, string> = { human: "Humana", "service-account": "Conta de serviço", bot: "Bot" };

function riskTagClass(score: number) {
  if (score >= 70) return "status-tag shadow";
  if (score >= 40) return "status-tag pending";
  return "status-tag documented";
}

function healthTagStatus(provider: IdentityProvider): "healthy" | "unhealthy" | "unknown" {
  if (provider.status === "healthy") return "healthy";
  if (provider.status === "error") return "unhealthy";
  return "unknown";
}

const emptyForm = { kind: "keycloak" as Kind, displayName: "", baseUrl: "", realmOrTenant: "", region: "us-east-1", clientId: "", clientSecret: "", apiToken: "", accessKeyId: "", secretAccessKey: "", accessToken: "" };

function buildCredential(form: typeof emptyForm) {
  if (form.kind === "keycloak") return { clientSecret: form.clientSecret };
  if (form.kind === "okta") return { apiToken: form.apiToken };
  if (form.kind === "aws") return { accessKeyId: form.accessKeyId, secretAccessKey: form.secretAccessKey };
  return { accessToken: form.accessToken };
}

const KIND_LABEL: Record<string, string> = { keycloak: "Keycloak", okta: "Okta", aws: "AWS IAM", google: "Google Workspace" };

function ProvidersTab() {
  const { refreshIntervals } = useDashboardShell();
  const providersResource = usePollingResource(() => apiGet<{ providers: IdentityProvider[] }>("/api/v1/identity-providers"), { intervalMs: refreshIntervals.itdr });
  useRefreshable(() => void providersResource.refresh());
  const providers = providersResource.data?.providers ?? [];

  const [form, setForm] = useState(emptyForm);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [testingId, setTestingId] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const created = await apiPost<IdentityProvider>("/api/v1/identity-providers", {
        kind: form.kind,
        displayName: form.displayName.trim(),
        baseUrl: form.baseUrl.trim() || undefined,
        realmOrTenant: form.realmOrTenant.trim() || undefined,
        region: form.kind === "aws" ? form.region.trim() : undefined,
        clientId: form.kind === "keycloak" ? form.clientId.trim() : undefined,
        credential: buildCredential(form),
      });
      setForm(emptyForm);
      void providersResource.refresh();
      // Testa a conexão automaticamente - sem isso o usuário fica sem saber se a credencial que
      // acabou de colar realmente funciona até o próximo ciclo do DurtScope (minutos depois).
      void testConnection(created.id, created.displayName);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Não foi possível cadastrar o provedor de identidade");
    } finally {
      setBusy(false);
    }
  }

  async function toggle(provider: IdentityProvider) {
    setError("");
    try {
      await apiPut(`/api/v1/identity-providers/${provider.id}`, {
        displayName: provider.displayName,
        baseUrl: provider.baseUrl ?? undefined,
        realmOrTenant: provider.realmOrTenant ?? undefined,
        region: provider.region ?? undefined,
        clientId: provider.clientId ?? undefined,
        enabled: !provider.enabled,
      });
      void providersResource.refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Não foi possível atualizar o provedor de identidade");
    }
  }

  async function remove(id: string) {
    setError("");
    try {
      await apiDelete(`/api/v1/identity-providers/${id}`);
      void providersResource.refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Não foi possível remover o provedor de identidade");
    }
  }

  async function testConnection(id: string, displayName: string) {
    setTestingId(id);
    try {
      await apiPost(`/api/v1/identity-providers/${id}/test`, {});
      notify(`Conexão com "${displayName}" verificada com sucesso.`, "success");
    } catch (reason) {
      // status/lastError também já foram persistidos pela API - o refresh abaixo atualiza o
      // badge da linha - mas sem esse toast o usuário só descobre o resultado passando o mouse
      // no badge, então mostra a mensagem amigável (já traduzida por extractErrorMessage) na hora.
      notify(reason instanceof Error ? reason.message : `Não foi possível testar a conexão com "${displayName}".`, "error");
    } finally {
      setTestingId(null);
      void providersResource.refresh();
    }
  }

  return <>
    <HelpCallout title="O que o DurtScope faz">
      Conecta no seu provedor de identidade (Keycloak, Okta, AWS IAM ou Google Workspace) pra listar contas humanas e de serviço, calcular um risco por identidade e permitir revogação real quando algo parecer comprometido ou obsoleto.
    </HelpCallout>
    <CollapsibleForm hasData={providers.length > 0} title="Cadastrar provedor de identidade" summary={<small className="muted">{providers.length} cadastrado{providers.length === 1 ? "" : "s"}</small>}>
      <form className="inline-form" onSubmit={submit}>
        <div className="form-grid">
          <label>Provider<select value={form.kind} onChange={(event) => setForm({ ...form, kind: event.target.value as Kind })}>
            <option value="keycloak">Keycloak</option><option value="okta">Okta</option><option value="aws">AWS IAM</option><option value="google">Google Workspace</option>
          </select></label>
          <label>Nome de exibição<input value={form.displayName} onChange={(event) => setForm({ ...form, displayName: event.target.value })} required /></label>
          {form.kind !== "aws" && <label>Base URL<input type="url" value={form.baseUrl} onChange={(event) => setForm({ ...form, baseUrl: event.target.value })} placeholder="https://identity.example.com" required={form.kind !== "google"} /></label>}
          {form.kind === "aws" && <label>Região<input value={form.region} onChange={(event) => setForm({ ...form, region: event.target.value })} required /></label>}
          {form.kind === "keycloak" && <><label>Realm<input value={form.realmOrTenant} onChange={(event) => setForm({ ...form, realmOrTenant: event.target.value })} required /></label><label>Client ID<input value={form.clientId} onChange={(event) => setForm({ ...form, clientId: event.target.value })} required /></label></>}
          {form.kind === "google" && <label>Customer ID<input value={form.realmOrTenant} onChange={(event) => setForm({ ...form, realmOrTenant: event.target.value })} placeholder="my_customer" /></label>}
          {form.kind === "keycloak" && <label>Client secret<input type="password" value={form.clientSecret} onChange={(event) => setForm({ ...form, clientSecret: event.target.value })} autoComplete="new-password" required /><small className="muted">O DurtScope sincroniza via OAuth2 client_credentials, que exige um client confidencial (com secret) no Keycloak — clients públicos não autenticam nesse fluxo de máquina-a-máquina.</small></label>}
          {form.kind === "okta" && <label>API token<input type="password" value={form.apiToken} onChange={(event) => setForm({ ...form, apiToken: event.target.value })} autoComplete="new-password" required /></label>}
          {form.kind === "aws" && <><label>Access key ID<input value={form.accessKeyId} onChange={(event) => setForm({ ...form, accessKeyId: event.target.value })} autoComplete="off" required /></label><label>Secret access key<input type="password" value={form.secretAccessKey} onChange={(event) => setForm({ ...form, secretAccessKey: event.target.value })} autoComplete="new-password" required /></label></>}
          {form.kind === "google" && <label>Access token<input type="password" value={form.accessToken} onChange={(event) => setForm({ ...form, accessToken: event.target.value })} autoComplete="new-password" required /></label>}
        </div>
        <div className="form-actions"><span className="muted">Credenciais são cifradas antes de persistir e nunca retornam nas respostas.</span><button className="primary-button" type="submit" disabled={busy}><Plus size={16} /> {busy ? "Cadastrando..." : "Adicionar provedor"}</button></div>
      </form>
    </CollapsibleForm>
    {error && <div className="notice error"><AlertTriangle size={16} />{error}</div>}
    <div className="resource-list">
      {providersResource.loading && !providersResource.data ? <div className="loader-line" /> : providers.length ? providers.map((provider) => <div className="resource-card" key={provider.id}>
        <div><strong><Users size={13} style={{ marginRight: 6, verticalAlign: "-2px" }} />{provider.displayName}</strong><small>{KIND_LABEL[provider.kind] ?? provider.kind}{provider.realmOrTenant ? ` · ${provider.realmOrTenant}` : ""}</small></div>
        <StatusTag status={healthTagStatus(provider)} title={provider.lastError ?? undefined} />
        <span className={provider.enabled ? "status-tag enabled" : "status-tag disabled"}>{provider.enabled ? "Ativo" : "Pausado"}</span>
        <div className="resource-actions">
          <button className="ghost-button" onClick={() => void testConnection(provider.id, provider.displayName)} disabled={testingId === provider.id}>{testingId === provider.id ? "Testando..." : "Testar conexão"}</button>
          <button className="ghost-button" onClick={() => void toggle(provider)}>{provider.enabled ? "Pausar" : "Reativar"}</button>
          <button className="danger-button" onClick={() => void remove(provider.id)}><Trash2 size={13} /> Remover</button>
        </div>
      </div>) : <EmptyState label="Nenhum provedor de identidade cadastrado ainda" />}
    </div>
  </>;
}

function IdentitiesTab() {
  const { refreshIntervals } = useDashboardShell();
  const identitiesResource = usePollingResource(() => apiGet<{ identities: Identity[] }>("/api/v1/itdr/identities"), { intervalMs: refreshIntervals.itdr });
  useRefreshable(() => void identitiesResource.refresh());
  const identities = identitiesResource.data?.identities ?? [];
  const [revokingId, setRevokingId] = useState<string | null>(null);

  async function revoke(identity: Identity) {
    setRevokingId(identity.id);
    try {
      await apiPost(`/api/v1/identities/${identity.id}/revoke`, {});
      notify(`Acesso de "${identity.name}" revogado.`, "success");
      void identitiesResource.refresh();
    } catch (reason) {
      notify(reason instanceof Error ? reason.message : `Não foi possível revogar "${identity.name}".`, "error");
    } finally {
      setRevokingId(null);
    }
  }

  return <>
    <HelpCallout title="Identidades descobertas">
      Contas humanas e de serviço encontradas nos provedores conectados, com um risco calculado a partir de idade, permissões, tipo e diversidade de IPs de acesso. &ldquo;Revogar&rdquo; desativa a conta (ou apaga as chaves, no caso de contas de serviço AWS) direto no provedor.
    </HelpCallout>
    <div className="resource-list">
      {identitiesResource.loading && !identitiesResource.data ? <div className="loader-line" /> : identities.length ? identities.map((identity) => <div className="resource-card" key={identity.id}>
        <div>
          <strong><Users size={13} style={{ marginRight: 6, verticalAlign: "-2px" }} />{identity.name}</strong>
          <small>{KIND_LABEL[identity.providerKind] ?? identity.providerKind} · {IDENTITY_KIND_LABEL[identity.kind] ?? identity.kind}{identity.lastSeenAt ? ` · visto em ${new Date(identity.lastSeenAt).toLocaleDateString("pt-BR")}` : ""}</small>
          {identity.credentials && identity.credentials.length > 0 && <small className="muted" style={{ display: "flex", alignItems: "center", gap: 4, marginTop: 4 }}><KeyRound size={11} /> {identity.credentials.length} credencial{identity.credentials.length === 1 ? "" : "is"} ({identity.credentials.filter((credential) => credential.status.toLowerCase() === "active").length} ativa{identity.credentials.filter((credential) => credential.status.toLowerCase() === "active").length === 1 ? "" : "s"})</small>}
        </div>
        <span className={riskTagClass(identity.riskScore)}>Risco {identity.riskScore}</span>
        <span className={identity.status === "active" ? "status-tag enabled" : "status-tag disabled"}>{identity.status === "active" ? "Ativa" : identity.status === "suspended" ? "Suspensa" : "Inativa"}</span>
        <div className="resource-actions">
          <button className="danger-button" onClick={() => void revoke(identity)} disabled={revokingId === identity.id || identity.status !== "active"}><ShieldOff size={13} /> {revokingId === identity.id ? "Revogando..." : "Revogar"}</button>
        </div>
      </div>) : <EmptyState label="Nenhuma identidade descoberta ainda" />}
    </div>
  </>;
}

export default function ItdrSettingsPage() {
  const [tab, setTab] = useState<Tab>("providers");
  return <div className="content settings-content">
    <ServiceBackLink />
    <SectionHeading kicker="DURTSCOPE" title="Identidades e provedores" description="Conectores que o DurtScope consulta e as identidades descobertas por eles." />
    <div className="segmented" style={{ marginBottom: 24 }}>
      <button type="button" className={tab === "providers" ? "selected" : ""} onClick={() => setTab("providers")}>Provedores</button>
      <button type="button" className={tab === "identities" ? "selected" : ""} onClick={() => setTab("identities")}>Identidades</button>
    </div>
    {tab === "providers" ? <ProvidersTab /> : <IdentitiesTab />}
  </div>;
}
