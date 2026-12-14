"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { ChevronDown, ChevronLeft, ChevronUp, FileSearch, HelpCircle, Maximize2, Minimize2, RefreshCw } from "lucide-react";
import { requestRefresh } from "@/lib/refresh-bus";

export function EmptyState({ label }: { label: string }) {
  return <div className="empty-state"><FileSearch size={18} /><span>{label}</span></div>;
}

export function ServiceBackLink() {
  return <Link href="/dashboard/services" className="text-button" style={{ marginBottom: 14 }}><ChevronLeft size={14} /> Serviços</Link>;
}

export function HelpCallout({ title, children }: { title: string; children: React.ReactNode }) {
  return <div className="help-callout">
    <HelpCircle size={16} />
    <div><strong>{title}</strong>{children}</div>
  </div>;
}

export function Metric({ label, value, delta, icon: Icon, accent = "teal" }: { label: string; value: number; delta: string; icon: typeof FileSearch; accent?: string }) {
  return <div className={`metric-card ${accent}`}><div className="metric-icon"><Icon size={17} /></div><span>{label}</span><strong>{value.toLocaleString("pt-BR")}</strong><small>{delta}</small></div>;
}

export function SectionHeading({ kicker, title, description, count, actions }: { kicker: string; title: string; description?: string; count?: string; actions?: React.ReactNode }) {
  return <div className="section-heading">
    <div><span className="section-kicker">{kicker}</span><h3>{title}</h3>{description && <p className="muted">{description}</p>}</div>
    {count && <span className="count-label">{count}</span>}
    {actions}
  </div>;
}

const STATUS_TAG_LABEL: Record<string, string> = {
  healthy: "Saudável",
  unhealthy: "Falhando",
  pending: "Verificando…",
  unknown: "Sem dados ainda",
};

export function StatusTag({ status, title }: { status: "healthy" | "unhealthy" | "pending" | "unknown"; title?: string }) {
  return <span className={`status-tag ${status}`} title={title}>{STATUS_TAG_LABEL[status]}</span>;
}

/**
 * Recolhe o form de cadastro num resumo quando já existe pelo menos 1 registro, em vez de sempre
 * mostrar o formulário completo aberto - "Adicionar outro" reabre. Sem dados, começa aberto.
 *
 * `hasData` costuma chegar `false` no primeiro render (o fetch da lista ainda não resolveu) e só
 * vira `true` depois - sem o efeito abaixo, o `useState` inicial já travava `open=true` pra sempre,
 * mesmo com dados carregados. O efeito resincroniza `open` enquanto o usuário não tocou no
 * toggle manualmente; depois de um clique manual, a escolha do usuário passa a valer.
 */
export function CollapsibleForm({ hasData, title, summary, children }: { hasData: boolean; title: string; summary?: React.ReactNode; children: React.ReactNode }) {
  const [open, setOpen] = useState(!hasData);
  const userToggled = useRef(false);

  useEffect(() => {
    if (!userToggled.current) setOpen(!hasData);
  }, [hasData]);

  function toggle(next: boolean) {
    userToggled.current = true;
    setOpen(next);
  }

  if (!open) {
    return <button type="button" className="collapsible-summary" onClick={() => toggle(true)}>
      <span><strong>{title}</strong>{summary}</span>
      <span className="text-button"><ChevronDown size={14} /> Adicionar outro</span>
    </button>;
  }

  return <div className="collapsible-open">
    {hasData && <button type="button" className="text-button collapsible-collapse" onClick={() => toggle(false)}><ChevronUp size={14} /> Recolher</button>}
    {children}
  </div>;
}

export function RefreshButton({ loading }: { loading: boolean }) {
  return <button className="icon-button" onClick={requestRefresh} disabled={loading} aria-label="Atualizar dados">
    <RefreshCw size={17} className={loading ? "spin" : ""} />
  </button>;
}

// --- Modal ---

/**
 * Modal overlay with backdrop, optional loading state, expand/collapse toggle,
 * and close-on-escape. `open` controls visibility, `onClose` is called when the
 * user clicks the backdrop or Escape. `loading` shows a loading indicator inside
 * the modal instead of children. `wide` starts expanded; the user can toggle.
 */
export function Modal({ open, onClose, title, loading = false, children, wide = false }: { open: boolean; onClose: () => void; title: string; loading?: boolean; children: React.ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  const [expanded, setExpanded] = useState(wide);
  useEffect(() => {
    if (!open) return;
    function handleKey(event: KeyboardEvent) { if (event.key === 'Escape') onClose(); }
    document.addEventListener('keydown', handleKey);
    return () => document.removeEventListener('keydown', handleKey);
  }, [open, onClose]);

  if (!open) return null;

  return <div className="modal-backdrop" onClick={onClose}>
    <div className={`modal-panel ${expanded ? 'modal-wide' : ''}`} ref={ref} onClick={(event) => event.stopPropagation()}>
      <div className="modal-header">
        <strong>{title}</strong>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <button className="icon-button" onClick={() => setExpanded((value) => !value)} aria-label={expanded ? "Recolher" : "Expandir"} title={expanded ? "Recolher modal" : "Expandir modal"}>
            {expanded ? <Minimize2 size={15} /> : <Maximize2 size={15} />}
          </button>
          <button className="icon-button" onClick={onClose} aria-label="Fechar">&times;</button>
        </div>
      </div>
      <div className="modal-body">
        {loading ? <div className="loader-line" /> : children}
      </div>
    </div>
  </div>;
}

// --- HelpModal ---

/**
 * A small "?" button that opens a modal with the given help text. Every help callout on the
 * dashboard should use this instead of the inline HelpCallout component - keeps the UI clean
 * and the explanation accessible on demand.
 */
export function HelpModal({ title, children }: { title: string; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  return <>
    <button className="help-button" onClick={() => setOpen(true)} aria-label="Ajuda" title={title}>
      <HelpCircle size={14} />
    </button>
    <Modal open={open} onClose={() => setOpen(false)} title={title}>
      <div className="help-modal-content">{children}</div>
    </Modal>
  </>;
}

// --- Pagination ---

export function Pagination({ page, totalPages, onChange }: { page: number; totalPages: number; onChange: (page: number) => void }) {
  if (totalPages <= 1) return null;
  const pages: number[] = [];
  const start = Math.max(1, page - 1);
  const end = Math.min(totalPages, page + 1);
  for (let i = start; i <= end; i++) pages.push(i);

  return <div className="pagination">
    <button className="pagination-button" disabled={page <= 1} onClick={() => onChange(page - 1)}>Anterior</button>
    {pages.map((p) => <button key={p} className={`pagination-button ${p === page ? 'active' : ''}`} onClick={() => onChange(p)}>{p}</button>)}
    <button className="pagination-button" disabled={page >= totalPages} onClick={() => onChange(page + 1)}>Próximo</button>
  </div>;
}
