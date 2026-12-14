import Link from "next/link";
import { ArrowUpRight, Globe } from "lucide-react";

const MODULE_LINKS = [
  { href: "/durtwall", label: "DurtWall" },
  { href: "/durtshield", label: "DurtShield" },
  { href: "/durtguardian", label: "DurtGuardian" },
  { href: "/durtscope", label: "DurtScope" },
  { href: "/durtmask", label: "DurtMask" },
];

export function MarketingNav() {
  return (
    <nav className="landing-nav">
      <Link className="landing-brand" href="/"><span className="landing-mark"><Globe size={16} /></span>DurtOne</Link>
      <div className="landing-nav-links">
        {MODULE_LINKS.map((module) => <a key={module.href} href={module.href}>{module.label}</a>)}
        <a href="/#planos">Planos</a>
        <Link href="/dashboard">Entrar <ArrowUpRight size={14} /></Link>
      </div>
    </nav>
  );
}

export function MarketingFooter() {
  return (
    <footer className="mk-footer">
      <div className="mk-footer-brand">
        <span className="landing-brand"><span className="landing-mark"><Globe size={16} /></span>DurtOne</span>
        <p>Segurança digital contínua para empresas.</p>
      </div>
      <div>
        <strong>Produto</strong>
        {MODULE_LINKS.map((module) => <Link key={module.href} href={module.href}>{module.label}</Link>)}
        <a href="/#planos">Planos</a>
      </div>
      <div>
        <strong>Empresa</strong>
        <span className="mk-footer-todo">Sobre [DEFINIR]</span>
        <span className="mk-footer-todo">Contato [DEFINIR]</span>
      </div>
      <div>
        <strong>Legal</strong>
        <Link href="/termos">Termos de Uso</Link>
        <Link href="/privacidade">Política de Privacidade</Link>
        <span className="mk-footer-todo">Cookies [DEFINIR]</span>
      </div>
    </footer>
  );
}

export function SectionHead({ eyebrow, title, description }: { eyebrow: string; title: string; description?: string }) {
  return (
    <div className="mk-section-head">
      <p className="eyebrow">{eyebrow}</p>
      <h2>{title}</h2>
      {description && <p className="mk-section-lede">{description}</p>}
    </div>
  );
}

/** Horizontal numbered flow (attacker → honeypot → token → alert…). */
export function Flow({ steps }: { steps: string[] }) {
  return (
    <ol className="mk-flow">
      {steps.map((step, index) => (
        <li key={step}>
          <span className="mk-flow-num">{String(index + 1).padStart(2, "0")}</span>
          <p>{step}</p>
        </li>
      ))}
    </ol>
  );
}

/** Horizontal pill flow with arrow separators (evento → evento → ação). */
export function HFlow({ steps, tone = "teal" }: { steps: string[]; tone?: "teal" | "coral" }) {
  return (
    <div className={`mk-hflow ${tone === "coral" ? "coral" : ""}`}>
      {steps.map((step, index) => (
        <span key={step} className="mk-hflow-item">
          {index > 0 && <i aria-hidden>→</i>}
          <span className="mk-hflow-pill">{step}</span>
        </span>
      ))}
    </div>
  );
}

export function Faq({ items }: { items: Array<{ q: string; a: React.ReactNode }> }) {
  return (
    <div className="mk-faq">
      {items.map((item) => (
        <details key={item.q}>
          <summary>{item.q}</summary>
          <div className="mk-faq-answer">{item.a}</div>
        </details>
      ))}
    </div>
  );
}
