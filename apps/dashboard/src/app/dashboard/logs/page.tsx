"use client";

import { useMemo, useState } from "react";
import { apiGet } from "@/lib/api/client";
import { usePollingResource } from "@/hooks/use-polling-resource";
import { useRefreshable } from "@/hooks/use-refreshable";
import { useDashboardShell } from "@/components/dashboard-shell-context";
import { EmptyState, Pagination, SectionHeading } from "@/components/dashboard-ui";

type RequestLog = { id: string; method: string; path: string; status: number; remoteIp: string; blocked: boolean; reason: string | null; timestamp: string };

const PAGE_SIZE = 25;

type Filter = "all" | "blocked" | "monitor" | "allowed";

function logEventLabel(log: RequestLog) {
  if (log.blocked) return "Bloqueado pelo WAF";
  if (log.reason?.startsWith("waf_monitor")) return "Detectado (monitor)";
  return "Tráfego permitido";
}

function logFilterKind(log: RequestLog): Filter {
  if (log.blocked) return "blocked";
  if (log.reason?.startsWith("waf_monitor")) return "monitor";
  return "allowed";
}

export default function LogsPage() {
  const { refreshIntervals } = useDashboardShell();
  const [filter, setFilter] = useState<Filter>("all");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);

  // Paginação server-side para performance com muitos logs
  const offset = (page - 1) * PAGE_SIZE;
  const logsResource = usePollingResource(() => apiGet<{ logs: RequestLog[]; limit: number; offset: number }>(`/api/v1/logs?limit=${PAGE_SIZE}&offset=${offset}`), { intervalMs: refreshIntervals.logs });
  useRefreshable(() => void logsResource.refresh());
  const logs = logsResource.data?.logs ?? [];

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return logs.filter((log) => {
      if (filter !== "all" && logFilterKind(log) !== filter) return false;
      if (term && !(log.path + " " + log.method + " " + (log.remoteIp ?? "")).toLowerCase().includes(term)) return false;
      return true;
    });
  }, [logs, filter, search]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);

  return <div className="content">
    <SectionHeading kicker="TRÁFEGO" title="Eventos do perímetro" count={`${filtered.length} eventos`} />
    <div className="panel settings-panel" style={{ padding: "14px 16px", gap: "12px" }}>
      <div className="segmented">
        {([["all", "Todos"], ["blocked", "Bloqueados"], ["monitor", "Monitor"], ["allowed", "Permitidos"]] as [Filter, string][]).map(([value, label]) => (
          <button key={value} type="button" className={filter === value ? "selected" : ""} onClick={() => { setFilter(value); setPage(1); }}>{label}</button>
        ))}
      </div>
      <label>Buscar
        <input placeholder="path, método ou IP…" value={search} onChange={(event) => { setSearch(event.target.value); setPage(1); }} />
      </label>
    </div>
    <div className="panel table-panel">
      <div className="table-head"><span>Evento</span><span>Origem</span><span>Status</span><span>Horário</span></div>
      {filtered.length ? filtered.map((log) => <div className="table-row" key={log.id}>
        <div className="event-main"><strong>{logEventLabel(log)}</strong><code>{log.method} {log.path}</code>{log.reason && <small className="muted">{log.reason}</small>}</div>
        <span>{log.remoteIp}</span>
        <span className={log.blocked ? "status-code blocked" : "status-code"}>{log.status}</span>
        <time>{new Date(log.timestamp).toLocaleString("pt-BR")}</time>
      </div>) : <EmptyState label="Nenhum log corresponde ao filtro" />}
    </div>
    <Pagination page={safePage} totalPages={totalPages} onChange={setPage} />
  </div>;
}
