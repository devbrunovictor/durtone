import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { MarketingFooter, MarketingNav, SectionHead } from "@/components/marketing";

export const metadata: Metadata = {
  title: "DurtShield — Descoberta de APIs e Shadow APIs | DurtOne",
  description:
    "Descubra os endpoints que sua documentação não mostra. Inventário contínuo da superfície real da sua API, com estrutura de respostas e headers de segurança.",
};

const FEATURES = [
  ["Descoberta de endpoints", "Todo endpoint acessado no tráfego real entra no inventário."],
  ["Inventário contínuo", "A superfície é atualizada conforme a aplicação evolui, sem varredura manual."],
  ["Shadow APIs", "Endpoints ativos que não constam na documentação são sinalizados."],
  ["Contratos OpenAPI", "Envie sua documentação para classificar com precisão o que é oficial."],
  ["Inferência por uso", "Sem contrato? Endpoints com uso frequente são tratados como parte da aplicação real."],
  ["Shape das respostas", "Campos e tipos efetivamente retornados por cada endpoint."],
  ["Headers de segurança", "Presença e ausência de headers por endpoint."],
];

const HEADERS = ["X-Frame-Options", "CSP", "HSTS", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"];

export default function DurtShieldPage() {
  return (
    <main className="landing-page">
      <MarketingNav />

      <section className="mk-module-hero">
        <p className="eyebrow">DURTSHIELD · SUPERFÍCIE DE API</p>
        <h1>Descubra a API que sua documentação não mostra.</h1>
        <p className="landing-lede">O DurtShield observa o tráfego real da aplicação para descobrir endpoints utilizados, identificar Shadow APIs e mostrar a estrutura efetivamente retornada por cada endpoint.</p>
        <div className="landing-actions">
          <Link className="landing-primary" href="/dashboard">Descobrir minha superfície de API <ArrowUpRight size={16} /></Link>
          <a className="landing-secondary" href="#exemplo">Ver um exemplo</a>
        </div>
      </section>

      <section className="mk-section soft">
        <SectionHead eyebrow="O PROBLEMA" title="APIs podem continuar existindo mesmo quando deixam de aparecer na documentação." description="Versões antigas no ar, endpoints de teste esquecidos, integrações que ninguém lembra de ter criado. O OWASP API Security trata o gerenciamento inadequado do inventário de APIs como um risco específico." />
        <p className="mk-bridge">Nem toda Shadow API é vulnerável, mas você não pode proteger o que não sabe que existe.</p>
      </section>

      <section className="mk-section">
        <SectionHead eyebrow="O QUE O DURTSHIELD MOSTRA" title="A superfície real, não a documentada." />
        <div className="mk-feature-grid">
          {FEATURES.map(([title, text]) => <article key={title}><h3>{title}</h3><p>{text}</p></article>)}
        </div>
        <div className="mk-chips">{HEADERS.map((header) => <span key={header}>{header}</span>)}</div>
      </section>

      <section className="mk-section mint" id="exemplo">
        <SectionHead eyebrow="NO PAINEL" title="O que você vê." description="Cada endpoint descoberto entra na superfície com status, volume de uso, estrutura retornada e headers de segurança." />
        <div className="mk-examples">
          <div className="mk-endpoint-card">
            <div className="mk-endpoint-head"><span className="method get">GET</span><code>/rest/products/search</code><em className="status-tag documented">Documentado</em><em className="usage">Uso: Alto</em></div>
            <div className="mk-endpoint-body">
              <div><strong>Estrutura retornada</strong><code>status</code><code>data</code></div>
              <div><strong>Headers de segurança</strong><span className="mk-chip good">X-Content-Type-Options</span><span className="mk-chip good">X-Frame-Options</span></div>
            </div>
          </div>
          <div className="mk-endpoint-card">
            <div className="mk-endpoint-head"><span className="method get">GET</span><code>/internal/export</code><em className="status-tag shadow">Shadow API</em><em className="usage">Uso: Baixo</em></div>
            <div className="mk-endpoint-body">
              <div><strong>Estrutura retornada</strong><code>id</code><code>file</code></div>
              <div><strong>Headers ausentes</strong><span className="mk-chip coral">CSP</span><span className="mk-chip coral">HSTS</span></div>
            </div>
          </div>
        </div>
      </section>

      <section className="mk-section">
        <SectionHead eyebrow="ECOSSISTEMA" title="Descoberta que alimenta a proteção." description="O formato real dos endpoints descobertos pelo DurtShield torna as respostas de isca do DurtWall mais convincentes, e a superfície entra na leitura geral de risco." />
        <div className="mk-crosslinks">
          <Link href="/durtwall">Conhecer o DurtWall <ArrowUpRight size={14} /></Link>
        </div>
      </section>

      <section className="landing-cta">
        <div>
          <p className="eyebrow">COMECE HOJE</p>
          <h2>Descobrir minha superfície de API.</h2>
          <p>Aponte o domínio e veja os endpoints que seu ambiente realmente expõe.</p>
        </div>
        <Link className="landing-primary" href="/dashboard">Começar grátis <ArrowUpRight size={16} /></Link>
      </section>

      <MarketingFooter />
    </main>
  );
}
