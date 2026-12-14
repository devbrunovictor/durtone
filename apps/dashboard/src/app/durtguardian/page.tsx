import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { MarketingFooter, MarketingNav, SectionHead } from "@/components/marketing";

export const metadata: Metadata = {
  title: "DurtGuardian — Postura de segurança e drift na nuvem | DurtOne",
  description:
    "Monitore AWS, Azure e GCP em modo somente leitura. Detecte mudanças de configuração em relação à linha de base e acompanhe seu score de postura.",
};

const FEATURES = [
  ["AWS", "Monitoramento da configuração de ambientes Amazon Web Services."],
  ["Azure", "Monitoramento da configuração de ambientes Microsoft Azure."],
  ["GCP", "Monitoramento da configuração de ambientes Google Cloud Platform."],
  ["Somente leitura", "As credenciais usadas nunca permitem alterar sua infraestrutura."],
  ["Score de postura", "Uma leitura 0–100 da configuração de segurança da nuvem."],
  ["Linha de base", "A configuração conhecida é registrada e serva de referência."],
  ["Drift", "Recursos novos, modificados e removidos em relação à linha de base."],
];

export default function DurtGuardianPage() {
  return (
    <main className="landing-page">
      <MarketingNav />

      <section className="mk-module-hero">
        <p className="eyebrow">DURTGUARDIAN · POSTURA EM NUVEM</p>
        <h1>Sua nuvem muda. Você precisa saber quando.</h1>
        <p className="landing-lede">O DurtGuardian monitora periodicamente a configuração dos ambientes de nuvem e identifica mudanças em relação à linha de base conhecida.</p>
        <div className="landing-actions">
          <Link className="landing-primary" href="/dashboard">Monitorar minha nuvem <ArrowUpRight size={16} /></Link>
          <a className="landing-secondary" href="#drift">O que é drift</a>
        </div>
      </section>

      <section className="mk-section">
        <SectionHead eyebrow="O QUE O DURTGUARDIAN FAZ" title="Mudanças de infraestrutura viram eventos visíveis." />
        <div className="mk-feature-grid">
          {FEATURES.map(([title, text]) => <article key={title}><h3>{title}</h3><p>{text}</p></article>)}
        </div>
      </section>

      <section className="mk-section dark" id="drift">
        <SectionHead eyebrow="DRIFT" title="Uma mudança vira um evento visível." description="O DurtGuardian registra a configuração conhecida como linha de base e sinaliza o que mudou em relação a ela." />
        <div className="mk-panel-card">
          <div className="mk-panel-head">Drifts detectados · aws</div>
          <div className="mk-panel-row">
            <span className="dot coral" />
            <div><strong>s3://relatorios-prod</strong><small>privado → público</small></div>
            <em className="bad">novo</em>
          </div>
          <div className="mk-panel-row">
            <span className="dot teal" />
            <div><strong>iam-policy/admin-break-glass</strong><small>leitura → leitura + escrita</small></div>
            <em>modificado</em>
          </div>
          <div className="mk-panel-row">
            <span className="dot" />
            <div><strong>vm/etl-noturno</strong><small>recurso saiu do inventário</small></div>
            <em>removido</em>
          </div>
        </div>
        <p className="mk-note">O objetivo é tornar mudanças relevantes visíveis antes que se percam no meio das operações normais da infraestrutura.</p>
      </section>

      <section className="mk-section soft">
        <SectionHead eyebrow="SEGURANÇA EM PRIMEIRO LUGAR" title="O DurtGuardian realiza monitoramento somente leitura." description="Ele não altera sua infraestrutura. Correção automática [DEFINIR: roadmap de remediação]." />
      </section>

      <section className="mk-section">
        <SectionHead eyebrow="ECOSSISTEMA" title="Mudanças ganham autor." description="Drifts detectados na nuvem são cruzados com as identidades do DurtScope: quando o autor é conhecido, o evento ganha contexto." />
        <div className="mk-crosslinks">
          <Link href="/durtscope">Conhecer o DurtScope <ArrowUpRight size={14} /></Link>
        </div>
      </section>

      <section className="landing-cta">
        <div>
          <p className="eyebrow">COMECE HOJE</p>
          <h2>Monitorar minha nuvem.</h2>
          <p>Conecte uma credencial de leitura e veja sua postura ganhar forma.</p>
        </div>
        <Link className="landing-primary" href="/dashboard">Começar grátis <ArrowUpRight size={16} /></Link>
      </section>

      <MarketingFooter />
    </main>
  );
}
