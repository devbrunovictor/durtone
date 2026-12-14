import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { MarketingFooter, MarketingNav, SectionHead } from "@/components/marketing";

export const metadata: Metadata = {
  title: "DurtMask — Privacidade e anonimização de dados | DurtOne",
  description:
    "Proteja a identidade da sua empresa: navegação anônima, anonimização de dados sensíveis e monitoramento de vazamentos. Conformidade com LGPD.",
};

const FEATURES = [
  ["Navegação anônima", "Um proxy gerenciado que roteia o tráfego da empresa por IPs em várias regiões, ocultando o endereço real em pesquisas de mercado e acesso a serviços externos."],
  ["Anonimização de dados", "Uma API que detecta PII (CPF, e-mail, telefone, nomes) e substitui por dados fictícios, mas realistas — antes de testes, análises ou uso em IAs, em conformidade com a LGPD."],
  ["Monitoramento de privacidade", "Varredura contínua da dark web e de feeds de inteligência de ameaças, com alertas quando dados da sua empresa aparecem em vazamentos."],
];

const BEFORE = `{
  "nome": "Maria Souza",
  "cpf": "529.982.247-25",
  "email": "maria@empresa.com.br",
  "telefone": "(11) 98765-4321"
}`;

const AFTER = `{
  "nome": "Ana Oliveira",
  "cpf": "123.456.789-00",
  "email": "ana.oliveira@ficticio.com",
  "telefone": "(21) 91234-5678"
}`;

const PRIVACY_PLANS = [
  {
    name: "Privacy Basic", price: "US$ 29/mês", cta: "Começar", featured: false,
    ideal: "Para empresas que querem navegar e pesquisar sem expor o IP.",
    features: [["Proxy anônimo", "10 GB/mês"], ["Anonimização de dados", "—"], ["Monitoramento", "—"]],
  },
  {
    name: "Privacy Pro", price: "US$ 99/mês", cta: "Começar com Pro", featured: true,
    ideal: "Para equipes que usam dados sensíveis em testes, análises e IAs.",
    features: [["Proxy anônimo", "100 GB/mês"], ["Anonimização de dados", "API"], ["Monitoramento", "—"]],
  },
  {
    name: "Privacy Enterprise", price: "US$ 299/mês", cta: "Falar com vendas", featured: false,
    ideal: "Para operações com requisitos rigorosos de conformidade e vazamentos.",
    features: [["Proxy anônimo", "Ilimitado"], ["Anonimização de dados", "API + Batch"], ["Monitoramento", "Incluído"]],
  },
];

export default function DurtMaskPage() {
  return (
    <main className="landing-page">
      <MarketingNav />

      <section className="mk-module-hero">
        <p className="eyebrow">DURTMASK · PRIVACIDADE</p>
        <h1>Proteja a identidade da sua empresa.</h1>
        <p className="landing-lede">Navegue sem expor seu IP, anonimize dados sensíveis antes de testes e IAs, e receba alertas quando seus dados aparecerem em vazamentos.</p>
        <div className="landing-actions">
          <Link className="landing-primary" href="/dashboard">Começar com DurtMask <ArrowUpRight size={16} /></Link>
          <a className="landing-secondary" href="#anonimizacao">Ver um exemplo</a>
        </div>
      </section>

      <section className="mk-section soft">
        <SectionHead eyebrow="O PROBLEMA" title="Seus dados mais sensíveis circulam em lugares que você não controla." description="Cada base usada em testes, cada análise alimentada por IA e cada consulta externa expõe um pedaço da identidade da sua empresa — e um vazamento pode levar meses para ser percebido." />
        <p className="mk-bridge">A LGPD não é só sobre onde os dados são guardados. É sobre como eles são usados.</p>
      </section>

      <section className="mk-section">
        <SectionHead eyebrow="O QUE O DURTMASK FAZ" title="Três camadas para proteger a identidade do negócio." />
        <div className="mk-feature-grid">
          {FEATURES.map(([title, text]) => <article key={title}><h3>{title}</h3><p>{text}</p></article>)}
        </div>
      </section>

      <section className="mk-section mint" id="anonimizacao">
        <SectionHead eyebrow="ANONIMIZAÇÃO DE DADOS" title="Dados reais viram dados fictícios, mas realistas." description="A API do DurtMask detecta PII e substitui por valores plausíveis — preservando formato e contexto, sem preservar a identidade." />
        <div className="mk-examples">
          <div className="mk-panel-card">
            <div className="mk-panel-head">Antes · dados reais</div>
            <pre className="mk-code">{BEFORE}</pre>
          </div>
          <div className="mk-panel-card">
            <div className="mk-panel-head">Depois · anonimizado</div>
            <pre className="mk-code">{AFTER}</pre>
          </div>
        </div>
      </section>

      <section className="mk-section" id="planos">
        <SectionHead eyebrow="PLANOS" title="Privacidade que cabe no seu momento." description="O DurtMask está incluído em todos os planos do DurtOne — a diferença é a franquia de tráfego anônimo, não funcionalidades artificialmente bloqueadas. Comece só com o proxy, adicione anonimização quando usar dados em IAs, e suba para monitoramento quando o risco crescer." />
        <div className="mk-plans three">
          {PRIVACY_PLANS.map((plan) => (
            <article key={plan.name} className={`mk-plan ${plan.featured ? "featured" : ""}`}>
              {plan.featured && <em className="mk-plan-badge">Mais escolhido</em>}
              <h3>{plan.name}</h3>
              <strong className="mk-plan-price">{plan.price}</strong>
              <ul>
                {plan.features.map(([label, value]) => <li key={label}><span>{label}</span><span>{value}</span></li>)}
              </ul>
              <p className="mk-plan-ideal">{plan.ideal}</p>
              <Link className="landing-primary" href="/dashboard">{plan.cta} <ArrowUpRight size={15} /></Link>
            </article>
          ))}
        </div>
      </section>

      <section className="mk-section">
        <SectionHead eyebrow="ECOSSISTEMA" title="Privacidade que conversa com a proteção." description="No DurtWall, o modo anônimo faz o tráfego do seu site sair por IPs alternativos. No DurtShield, a anonimização pode tratar logs e bases antes de análises ou IAs." />
        <div className="mk-crosslinks">
          <Link href="/durtwall">Conhecer o DurtWall <ArrowUpRight size={14} /></Link>
          <Link href="/durtshield">Conhecer o DurtShield <ArrowUpRight size={14} /></Link>
        </div>
      </section>

      <section className="landing-cta">
        <div>
          <p className="eyebrow">COMECE HOJE</p>
          <h2>Proteger a identidade da sua empresa.</h2>
          <p>Navegue sem expor seu IP, anonimize dados antes de usar em IAs e receba alertas se algo seu vazar.</p>
        </div>
        <Link className="landing-primary" href="/dashboard">Começar grátis <ArrowUpRight size={16} /></Link>
      </section>

      <MarketingFooter />
    </main>
  );
}
