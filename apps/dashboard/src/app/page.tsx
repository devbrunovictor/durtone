import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight, EyeOff, ScanSearch, ShieldCheck, UserCog, Zap } from "lucide-react";
import { Faq, Flow, HFlow, MarketingFooter, MarketingNav, SectionHead } from "@/components/marketing";

export const metadata: Metadata = {
  title: "DurtOne — Visão contínua do risco digital da sua empresa",
  description:
    "Proteja aplicações, descubra APIs expostas, monitore sua nuvem e identifique riscos de acesso em uma única plataforma. Comece monitorando, sem instalar agentes.",
};

const MODULES = [
  { icon: Zap, href: "/durtwall", name: "DurtWall", tagline: "Proteção da aplicação e do tráfego, com uma camada de decepção que transforma varreduras em sinais." },
  { icon: ScanSearch, href: "/durtshield", name: "DurtShield", tagline: "Descoberta contínua da superfície real de APIs, incluindo o que a documentação esqueceu." },
  { icon: ShieldCheck, href: "/durtguardian", name: "DurtGuardian", tagline: "Monitoramento da postura de segurança da sua nuvem, com detecção de mudanças." },
  { icon: UserCog, href: "/durtscope", name: "DurtScope", tagline: "Visibilidade sobre quem, e o quê, ainda tem acesso ao seu ambiente." },
  { icon: EyeOff, href: "/durtmask", name: "DurtMask", tagline: "Privacidade corporativa: navegação anônima, anonimização de dados e monitoramento de vazamentos." },
];

const PLANS = [
  {
    name: "Starter", price: "US$ 29/mês", cta: "Começar", featured: false,
    ideal: "Sites institucionais e pequenos negócios.",
    limits: { "Requisições/mês": "500 mil", "Domínios": "1", "Endpoints": "100", "Identidades": "10", "Contas cloud": "0", "DurtMask (privacidade)": "5 GB" },
  },
  {
    name: "Pro", price: "US$ 99/mês", cta: "Começar com Pro", featured: true,
    ideal: "Startups e SaaS em crescimento.",
    limits: { "Requisições/mês": "2 milhões", "Domínios": "3", "Endpoints": "500", "Identidades": "50", "Contas cloud": "1", "DurtMask (privacidade)": "20 GB" },
  },
  {
    name: "Business", price: "US$ 249/mês", cta: "Começar com Business", featured: false,
    ideal: "E-commerces e médias empresas.",
    limits: { "Requisições/mês": "5 milhões", "Domínios": "5", "Endpoints": "1.000", "Identidades": "100", "Contas cloud": "3", "DurtMask (privacidade)": "50 GB" },
  },
  {
    name: "Enterprise", price: "US$ 499+/mês", cta: "Falar com vendas", featured: false,
    ideal: "Grandes empresas e ambientes personalizados.",
    limits: { "Requisições/mês": "Ilimitadas", "Domínios": "10+", "Endpoints": "5.000+", "Identidades": "500+", "Contas cloud": "10+", "DurtMask (privacidade)": "200+ GB" },
  },
];

const OVERAGE = [
  ["Requisições", "US$ 0,50 / 100 mil"],
  ["Domínios extras", "US$ 5 / domínio/mês"],
  ["Endpoints descobertos", "US$ 1 / 100 endpoints"],
  ["Identidades não-humanas", "US$ 0,50 / identidade"],
  ["Contas cloud extras", "US$ 20 / conta/mês"],
  ["DurtMask (excedente)", "US$ 2 / GB"],
  ["Drifts detectados", "US$ 2 / drift"],
  ["Rollbacks automáticos", "US$ 5 / rollback"],
];

const FAQ_ITEMS = [
  { q: "O que é o DurtOne?", a: "Uma plataforma de segurança que protege sua aplicação, descobre sua superfície real de APIs, monitora sua nuvem e dá visibilidade sobre identidades, tudo com um score único de risco." },
  { q: "Preciso instalar algum agente?", a: "Não. Você aponta o domínio via DNS e conecta nuvem e identidades com credenciais de leitura." },
  { q: "Posso começar somente monitorando?", a: "Sim. O modo de monitoramento mostra o que seria bloqueado, sem interferir no tráfego. Você ativa o bloqueio quando confiar nos resultados." },
  { q: "O que é uma Shadow API?", a: "Um endpoint ativo no tráfego real que não consta na documentação oficial. É uma categoria de risco reconhecida no OWASP API Security." },
  { q: "Como funciona o honeypot?", a: "Caminhos sensíveis varridos por atacantes recebem uma resposta de isca que imita o formato da sua aplicação, com uma credencial falsa rastreável (honeytoken). Se alguém usar o token, você é alertado." },
];

export default function LandingPage() {
  return (
    <main className="landing-page">
      <MarketingNav />

      {/* HERO */}
      <section className="landing-hero">
        <div className="landing-hero-copy">
          <p className="eyebrow">VISÃO CONTÍNUA DO RISCO DIGITAL</p>
          <h1>Proteção para o que você conhece. Visibilidade para o que você ainda não descobriu.</h1>
          <p className="landing-lede">O DurtOne protege suas aplicações, descobre APIs expostas, monitora sua nuvem e identifica riscos relacionados às suas identidades, tudo em uma única plataforma.</p>
          <div className="landing-actions">
            <Link className="landing-primary" href="/dashboard">Começar grátis <ArrowUpRight size={16} /></Link>
            <a className="landing-secondary" href="#solucao">Conhecer o DurtOne</a>
          </div>
        </div>
        <div className="mk-hero-visual" aria-label="Resumo visual do painel DurtOne">
          <div className="mk-hero-score">
            <div className="mk-gauge"><span>87</span><small>/100</small></div>
            <div><strong>Security Score</strong><small>Aplicação · Nuvem · Identidades</small></div>
          </div>
          <div className="mk-hero-events">
            <div className="mk-hero-event"><span className="pulse" /><div><strong>IP bloqueado no honeypot</strong><small>GET /.env · 203.0.113.7</small></div><em>honeypot</em></div>
            <div className="mk-hero-event"><span className="dot coral" /><div><strong>Shadow API detectada</strong><small>GET /internal/export</small></div><em>revisar</em></div>
            <div className="mk-hero-event"><span className="dot" /><div><strong>Drift na nuvem</strong><small>bucket público · aws</small></div><em>contexto</em></div>
          </div>
        </div>
      </section>

      {/* PROBLEMA */}
      <section className="mk-section" id="problema">
        <SectionHead eyebrow="O CENÁRIO" title="O problema não é apenas ser atacado. É não saber o que está acontecendo." />
        <div className="mk-cards">
          <article><h3>Aplicação</h3><p>Ataques chegam à sua aplicação todos os dias, de forma automatizada. Você precisa saber o que deve ser bloqueado, e o que merece investigação.</p></article>
          <article><h3>APIs</h3><p>Sua documentação mostra o que <em>deveria</em> existir. O tráfego real pode mostrar outra coisa: versões antigas no ar, endpoints que ninguém lembra de ter criado.</p></article>
          <article><h3>Infraestrutura e identidades</h3><p>Configurações mudam. Pessoas entram e saem. Contas de serviço e integrações antigas permanecem ativas muito depois de deverem ter sido desligadas.</p></article>
        </div>
        <p className="mk-bridge">Segurança começa quando você consegue enxergar seu ambiente.</p>
      </section>

      {/* SOLUÇÃO */}
      <section className="mk-section mint" id="solucao">
        <SectionHead eyebrow="A PLATAFORMA" title="O DurtOne reúne quatro dimensões da sua segurança." description="Sua aplicação, suas APIs, sua nuvem e suas identidades em uma única visão de segurança." />
        <div className="mk-modules">
          {MODULES.map(({ icon: Icon, href, name, tagline }) => (
            <Link key={name} href={href} className="mk-module">
              <span className="mk-module-icon"><Icon size={19} /></span>
              <h3>{name}</h3>
              <p>{tagline}</p>
              <span className="mk-module-cta">Conhecer {name} <ArrowUpRight size={14} /></span>
            </Link>
          ))}
        </div>
      </section>

      {/* DIFERENCIAL */}
      <section className="mk-section" id="diferencial">
        <SectionHead eyebrow="POR QUE É DIFERENTE" title="Mais do que bloquear. Descobrir, relacionar e entender." description="Soluções de proteção de aplicação concentram-se, tradicionalmente, no tráfego que chega à aplicação. O foco do DurtOne vai além." />
        <div className="mk-compare">
          <div className="mk-compare-col">
            <strong>Um WAF protege o tráfego.</strong>
            <p>Ele responde a uma pergunta: esta requisição deve passar?</p>
          </div>
          <div className="mk-compare-col accent">
            <strong>O DurtOne também responde:</strong>
            <ul>
              <li>O que está exposto?</li>
              <li>O que mudou?</li>
              <li>Quem possui acesso?</li>
              <li>Qual é o risco?</li>
              <li>O que esses eventos têm em comum?</li>
            </ul>
          </div>
        </div>
      </section>

      {/* DECEPÇÃO ATIVA */}
      <section className="mk-section dark" id="decepcao">
        <SectionHead eyebrow="DECEPÇÃO ATIVA" title="Quando alguém procura uma porta dos fundos, o DurtOne pode colocar uma porta falsa no caminho." description="Caminhos como /admin, /.env, /.git, /backup e tentativas de path traversal raramente são navegação legítima: são varreduras procurando o que responder." />
        <Flow steps={[
          "O atacante procura um caminho sensível",
          "O DurtOne identifica a tentativa",
          "O atacante recebe uma resposta de isca",
          "A resposta contém um honeytoken rastreável",
          "O uso posterior do token gera um alerta",
          "A origem pode ser bloqueada automaticamente",
        ]} />
        <p className="mk-note">O objetivo não é apenas impedir o acesso. É transformar determinadas tentativas de exploração em sinais úteis para investigação. O honeypot é uma camada a mais de inteligência, não substitui as demais proteções, e nenhum sistema garante identificar todo atacante.</p>
      </section>

      {/* SECURITY SCORE */}
      <section className="mk-section" id="score">
        <SectionHead eyebrow="SECURITY SCORE" title="Uma única nota para entender onde sua segurança precisa de atenção." description="O Security Score transforma sinais de diferentes áreas em uma visão executiva de 0 a 100." />
        <div className="mk-score-wrap">
          <div className="mk-gauge big"><span>87</span><small>/100</small></div>
          <div className="mk-score-weights">
            <div><strong>Aplicação</strong><span className="bar" style={{ width: "40%" }} /><em>40%</em></div>
            <div><strong>Nuvem</strong><span className="bar mint" style={{ width: "30%" }} /><em>30%</em></div>
            <div><strong>Identidades</strong><span className="bar yellow" style={{ width: "30%" }} /><em>30%</em></div>
          </div>
        </div>
        <p className="mk-note">A pontuação não representa uma certificação nem garante que uma empresa esteja livre de riscos. Ela serve para facilitar acompanhamento, priorização e comunicação, coerente com uma visão de segurança baseada em risco, como a adotada pelo NIST CSF 2.0.</p>
      </section>

      {/* CORRELAÇÃO */}
      <section className="mk-section mint" id="correlacao">
        <SectionHead eyebrow="CORRELAÇÃO" title="Eventos isolados mostram sinais. Eventos relacionados mostram contexto." />
        <div className="mk-correlate">
          <div>
            <strong>Ataque à aplicação</strong>
            <HFlow tone="coral" steps={["Ataque bloqueado", "IP identificado", "Identidade relacionada", "Risco elevado", "Recomendação de ação"]} />
          </div>
          <div>
            <strong>Mudança na nuvem</strong>
            <HFlow steps={["Mudança na nuvem", "Identidade responsável", "Evento contextualizado"]} />
          </div>
        </div>
        <p className="mk-note">O DurtOne cruza as informações disponíveis no seu ambiente para ajudar a transformar eventos isolados em contexto de segurança.</p>
      </section>

      {/* COMO COMEÇAR */}
      <section className="mk-section" id="comecar">
        <SectionHead eyebrow="COMO COMEÇAR" title="Comece observando. Proteja quando estiver pronto." />
        <div className="mk-steps">
          <article><span>01</span><h3>Conecte</h3><p>Aponte seu domínio para o DurtOne.</p></article>
          <article><span>02</span><h3>Observe</h3><p>Comece em modo de monitoramento e veja o comportamento real da sua aplicação.</p></article>
          <article><span>03</span><h3>Proteja</h3><p>Depois de validar os resultados, ative os bloqueios.</p></article>
        </div>
        <p className="mk-bridge">Sem agente. Sem appliance. Sem instalar software na sua aplicação.</p>
      </section>

      {/* PLANOS */}
      <section className="mk-section mint" id="planos">
        <SectionHead eyebrow="PLANOS" title="Escolha o tamanho da proteção que sua empresa precisa." description="Todos os planos incluem os cinco módulos: DurtWall, DurtShield, DurtGuardian, DurtScope e DurtMask. A diferença é capacidade e volume de uso, não funcionalidades artificialmente bloqueadas. Todos têm acesso à plataforma. Você paga de acordo com o tamanho do ambiente." />
        <div className="mk-plans">
          {PLANS.map((plan) => (
            <article key={plan.name} className={`mk-plan ${plan.featured ? "featured" : ""}`}>
              {plan.featured && <em className="mk-plan-badge">Mais escolhido</em>}
              <h3>{plan.name}</h3>
              <strong className="mk-plan-price">{plan.price}</strong>
              <ul>
                {Object.entries(plan.limits).map(([label, value]) => <li key={label}><span>{label}</span><span>{value}</span></li>)}
              </ul>
              <p className="mk-plan-ideal">{plan.ideal}</p>
              <Link className="landing-primary" href="/dashboard">{plan.cta} <ArrowUpRight size={15} /></Link>
            </article>
          ))}
        </div>
      </section>

      {/* OVERAGE */}
      <section className="mk-section" id="overage">
        <SectionHead eyebrow="EXCEDENTES" title="Precisou crescer? Não precisa trocar de plano imediatamente." />
        <table className="mk-table">
          <thead><tr><th>Métrica</th><th>Excedente</th></tr></thead>
          <tbody>{OVERAGE.map(([metric, price]) => <tr key={metric}><td>{metric}</td><td>{price}</td></tr>)}</tbody>
        </table>
        <p className="mk-note">O consumo acima da franquia do plano é contabilizado ao longo do ciclo de cobrança e exibido no painel antes de virar fatura. [DEFINIR: detalhamento exato de contabilização e ciclo]</p>
      </section>

      {/* FAQ */}
      <section className="mk-section" id="faq">
        <SectionHead eyebrow="DÚVIDAS FREQUENTES" title="Perguntas que toda empresa faz antes de começar." />
        <Faq items={FAQ_ITEMS} />
      </section>

      {/* CTA FINAL */}
      <section className="landing-cta">
        <div>
          <p className="eyebrow">COMECE HOJE</p>
          <h2>Comece sabendo o que está acontecendo.</h2>
          <p>Proteja suas aplicações, descubra sua superfície de APIs, acompanhe sua nuvem e entenda os riscos das suas identidades, tudo em uma única plataforma.</p>
        </div>
        <Link className="landing-primary" href="/dashboard">Começar grátis <ArrowUpRight size={16} /></Link>
      </section>

      <MarketingFooter />
    </main>
  );
}
