"use client";

import { useMemo, useState } from "react";
import { AlertTriangle, Bell, BellOff, Settings2, Upload } from "lucide-react";
import { apiGet, apiPost, apiPut } from "@/lib/api/client";
import { usePollingResource } from "@/hooks/use-polling-resource";
import { useRefreshable } from "@/hooks/use-refreshable";
import { requestRefresh } from "@/lib/refresh-bus";
import { useDashboardShell } from "@/components/dashboard-shell-context";
import { EmptyState, HelpModal, Modal, Pagination, SectionHeading } from "@/components/dashboard-ui";

type Endpoint = { method: string; path: string; count: number; documented: boolean; shadow: boolean };

const PAGE_SIZE = 20;

function endpointStatusLabel(endpoint: Endpoint) {
  if (endpoint.shadow) return "Shadow API";
  if (endpoint.documented) return "Documentado";
  return "Não classificado";
}

function endpointStatusClass(endpoint: Endpoint) {
  if (endpoint.shadow) return "status-tag shadow";
  if (endpoint.documented) return "status-tag documented";
  return "status-tag";
}

export default function SurfacePage() {
  const { stats, refreshIntervals } = useDashboardShell();
  const endpointsResource = usePollingResource(() => apiGet<{ endpoints: Endpoint[] }>("/api/v1/endpoints"), { intervalMs: refreshIntervals.endpoints });
  useRefreshable(() => void endpointsResource.refresh());
  const endpoints = endpointsResource.data?.endpoints ?? [];

  const [openapiText, setOpenapiText] = useState("");
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState("");
  const [uploadSuccess, setUploadSuccess] = useState(false);
  const [savingBadge, setSavingBadge] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [page, setPage] = useState(1);

  const totalPages = Math.max(1, Math.ceil(endpoints.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageEndpoints = endpoints.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  async function uploadOpenApi() {
    setUploading(true);
    setUploadError("");
    setUploadSuccess(false);
    try {
      const parsed = JSON.parse(openapiText);
      await apiPost("/api/v1/openapi", parsed);
      setUploadSuccess(true);
      setTimeout(() => void endpointsResource.refresh(), 500);
    } catch (reason) {
      setUploadError(reason instanceof Error ? reason.message : "OpenAPI inválido");
    } finally {
      setUploading(false);
    }
  }

  async function toggleBadge(enable: boolean) {
    setSavingBadge(true);
    try {
      await apiPut("/api/v1/tenant/notifications", { surfaceBadgeEnabled: enable });
      requestRefresh();
    } catch {
      // best-effort; the next poll will sync
    } finally {
      setSavingBadge(false);
    }
  }

  return <div className="content">
    <SectionHeading
      kicker="DURTSHIELD"
      title="Superfície de API"
      count={`${endpoints.filter((endpoint) => endpoint.shadow).length} shadow`}
      actions={<>
        <HelpModal title="O que é o DurtShield?">
          <p>O DurtShield descobre automaticamente todos os endpoints que estão sendo acessados no seu domínio — inclusive aqueles que seu time não documentou (<strong>Shadow APIs</strong>).</p>
          <p>A classificação usa duas camadas:</p>
          <ul>
            <li><strong>1. Contrato OpenAPI</strong> — se você enviar um contrato, ele vira a referência: endpoints no tráfego que <em>não</em> estão no contrato são Shadow APIs.</li>
            <li><strong>2. Inferência por uso</strong> — sem contrato, endpoints com acesso frequente (&ge; 3 hits) são considerados parte da aplicação real; os demais ficam como Shadow API.</li>
          </ul>
          <p>O contrato aumenta a acurácia, mas não é obrigatório. A superfície também mostra o shape (campos/tipos) e os security headers de cada endpoint, capturados do tráfego real.</p>
        </HelpModal>
        <button className="primary-button" onClick={() => setSettingsOpen(true)}><Settings2 size={15} /> Configuração</button>
      </>}
    />
    <div className="panel settings-panel">
      <label>Upload do contrato OpenAPI (JSON)
        <textarea className="code-textarea" rows={6} spellCheck={false} value={openapiText} onChange={(event) => { setOpenapiText(event.target.value); setUploadSuccess(false); }} placeholder={'Cole o JSON do seu OpenAPI aqui\n{"openapi":"3.0.0","paths":{...}}'} />
      </label>
      {uploadError && <div className="notice error"><AlertTriangle size={16} />{uploadError}</div>}
      {uploadSuccess && <div className="notice info">Contrato OpenAPI salvo. A classificação será reaplicada nos endpoints nos próximos segundos.</div>}
      <div className="form-actions">
        <button className="primary-button" onClick={uploadOpenApi} disabled={uploading || !openapiText.trim()}><Upload size={16} /> {uploading ? "Enviando..." : "Fazer upload do OpenAPI"}</button>
      </div>
    </div>
    <div className="panel table-panel">
      <div className="table-head surface-head"><span>Endpoint</span><span>Acessos</span><span>Status</span></div>
      {pageEndpoints.length ? pageEndpoints.map((endpoint) => <div className="table-row surface-table-row" key={`${endpoint.method}-${endpoint.path}`}>
        <div><span className={`method ${endpoint.method.toLowerCase()}`}>{endpoint.method}</span><code>{endpoint.path}</code></div>
        <span>{endpoint.count.toLocaleString("pt-BR")}</span>
        <span className={endpointStatusClass(endpoint)}>{endpointStatusLabel(endpoint)}</span>
      </div>) : <EmptyState label="Nenhum endpoint descoberto" />}
    </div>
    <Pagination page={safePage} totalPages={totalPages} onChange={setPage} />
    <Modal open={settingsOpen} onClose={() => setSettingsOpen(false)} title="Configuração de notificação" loading={savingBadge}>
      <div className="help-modal-content">
        <p>Controle se o menu lateral exibe o <strong>contador de Shadow APIs</strong> descobertas.</p>
        <button className={`ghost-button ${stats.surfaceBadgeEnabled ? "active" : ""}`} style={{ justifySelf: "start" }} onClick={() => void toggleBadge(!stats.surfaceBadgeEnabled)} disabled={savingBadge}>
          {stats.surfaceBadgeEnabled ? <><BellOff size={14} /> Desativar contador</> : <><Bell size={14} /> Ativar contador</>}
        </button>
        <small className="muted">{stats.surfaceBadgeEnabled ? "Ativo: o badge aparece no menu." : "Inativo (padrão): o badge não aparece."}</small>
      </div>
    </Modal>
  </div>;
}
