import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { MarketingFooter, MarketingNav, SectionHead } from "@/components/marketing";

export const metadata: Metadata = {
  title: "DurtScope — Segurança e visibilidade de identidades | DurtOne",
  description:
    "Encontre acessos que deveriam ter sido revogados. Inventarie identidades humanas e de serviço, detecte contas inativas e avalie risco de acesso.",
};

const CONNECTORS = ["Keycloak", "Okta", "AWS IAM", "Google Workspace"];
const CATEGORIES = [["Pessoas", "Colaboradores e contractors com acesso aos sistemas."], ["Contas de serviço", "Integrações e aplicações que autenticam em seu nome."], ["Bots", "Automações que raramente são revisadas."]];

export default function DurtScopePage() {
  return (
    <main className="landing-page">
      <MarketingNav />

      <section className="mk-module-hero">
        <p className="eyebrow">DURTSCOPE · IDENTIDADES</p>
        <h1>Saiba quem ainda pode acessar seu ambiente.</h1>
        <p className="landing-lede">O DurtScope centraliza a visão sobre identidades humanas e não-humanas, identifica sinais de risco e permite agir diretamente sobre acessos quando necessário.</p>
        <div className="landing-actions">
          <Link className="landing-primary" href="/dashboard">Avaliar minhas identidades <ArrowUpRight size={16} /></Link>
          <a className="landing-secondary" href="#inventario">Ver o inventário</a>
        </div>
      </section>

      <section className="mk-section soft">
        <SectionHead eyebrow="CONECTORES" title="Conecte onde suas identidades já vivem." />
        <div className="mk-chips">{CONNECTORS.map((connector) => <span key={connector}>{connector}</span>)}</div>
      </section>

      <section className="mk-section" id="inventario">
        <SectionHead eyebrow="INVENTÁRIO" title="Três tipos de acesso. Uma única visão." description="Cada identidade aparece com nome, tipo, última atividade, score de risco e status." />
        <div className="mk-cards">
          {CATEGORIES.map(([title, text]) => <article key={title}><h3>{title}</h3><p>{text}</p></article>)}
        </div>
      </section>

      <section className="mk-section dark" id="risco">
        <SectionHead eyebrow="RISCO" title="Contas stale, alto risco e acessos que merecem investigação." description="Conta stale: identidade sem atividade por 30 dias ou mais." />
        <div className="mk-panel-card">
          <div className="mk-panel-head">Inventário de identidades · okta</div>
          <div className="mk-panel-row">
            <span className="dot teal" />
            <div><strong>Maria Souza</strong><small>Pessoa · última atividade: hoje</small></div>
            <em className="good">risco 12</em>
          </div>
          <div className="mk-panel-row">
            <span className="dot coral" />
            <div><strong>deploy-bot</strong><small>Conta de serviço · última atividade: há 40 dias</small></div>
            <em className="bad">risco 74 · stale</em>
          </div>
          <div className="mk-panel-row">
            <span className="dot coral" />
            <div><strong>joao.silva</strong><small>Pessoa · última atividade: há 92 dias</small></div>
            <em className="bad">risco 81 · stale</em>
          </div>
        </div>
        <p className="mk-note">Quando disponível para o provedor conectado, a revogação pode ser realizada diretamente pelo painel. O fluxo exato varia conforme o provedor.</p>
      </section>

      <section className="mk-section mint">
        <SectionHead eyebrow="ECOSSISTEMA" title="Identidades dão rosto aos eventos." description="É o elo da correlação: ataques bloqueados e mudanças na nuvem ganham contexto quando o IP ou o autor pertence a uma identidade inventariada." />
        <div className="mk-crosslinks">
          <Link href="/durtwall">Conhecer o DurtWall <ArrowUpRight size={14} /></Link>
          <Link href="/durtguardian">Conhecer o DurtGuardian <ArrowUpRight size={14} /></Link>
        </div>
      </section>

      <section className="landing-cta">
        <div>
          <p className="eyebrow">COMECE HOJE</p>
          <h2>Avaliar minhas identidades.</h2>
          <p>Conecte um provedor e descubra quem — e o quê — ainda tem acesso ao seu ambiente.</p>
        </div>
        <Link className="landing-primary" href="/dashboard">Começar grátis <ArrowUpRight size={16} /></Link>
      </section>

      <MarketingFooter />
    </main>
  );
}
