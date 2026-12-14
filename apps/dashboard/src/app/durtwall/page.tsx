import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { MarketingFooter, MarketingNav, SectionHead } from "@/components/marketing";

export const metadata: Metadata = {
  title: "DurtWall — WAF gerenciado para sua aplicação | DurtOne",
  description:
    "O DurtWall é o WAF do DurtOne: fica na frente do seu domínio, inspeciona o tráfego e decide o que bloquear. Monitore antes de bloquear e transforme varreduras em sinais.",
};

const FEATURES = [
  ["WAF gerenciado", "O tráfego do seu domínio passa pelo DurtWall antes de chegar à aplicação. Nada para instalar."],
  ["Somente monitorar", "Veja o que seria bloqueado antes de aplicar qualquer regra ao tráfego real."],
  ["Bloqueio seletivo", "Regras aplicadas ao tráfego, com registro do que foi contido e por qual motivo."],
  ["Regras customizadas", "Adicione regras próprias que se somam à proteção base, nunca a substituem."],
  ["Rate limiting", "Proteção contra abuso por volume de requisições por origem."],
  ["Bloqueio automático de IP", "Origens que caem na decepção são bloqueadas em requisições reais por um período configurável."],
  ["Bloqueio distribuído", "O bloqueio se propaga por toda a borda. O atacante não encontra outra instância para testar."],
  ["Modo stealth", "Para origens bloqueadas, a aplicação pode receber uma resposta vazia em vez de um bloqueio explícito."],
  ["Honeypot e honeytoken", "Varreduras a caminhos sensíveis recebem uma isca com credencial falsa rastreável."],
];

export default function DurtWallPage() {
  return (
    <main className="landing-page">
      <MarketingNav />

      <section className="mk-module-hero">
        <p className="eyebrow">DURTWALL · WAF GERENCIADO</p>
        <h1>O WAF que protege sua aplicação sem travar sua operação.</h1>
        <p className="landing-lede">O DurtWall fica na frente do seu domínio e inspeciona todo o tráfego que chega: bloqueia o que é malicioso, observa o que é suspeito e transforma varreduras em sinais úteis. Você aponta o DNS e começa monitorando.</p>
        <div className="landing-actions">
          <Link className="landing-primary" href="/dashboard">Proteger minha aplicação <ArrowUpRight size={16} /></Link>
        </div>
      </section>

      <section className="mk-section">
        <SectionHead eyebrow="O QUE O DURTWALL FAZ" title="Proteção completa, do bloqueio à inteligência." />
        <div className="mk-feature-grid">
          {FEATURES.map(([title, text]) => <article key={title}><h3>{title}</h3><p>{text}</p></article>)}
        </div>
      </section>

      <section className="mk-section soft" id="painel">
        <SectionHead eyebrow="NO PAINEL" title="Cada decisão do WAF fica registrada." description="Eventos bloqueados e capturas de decepção aparecem na tela de Eventos com a origem, o status e o motivo, para você auditar e ajustar." />
        <div className="mk-panel-card">
          <div className="mk-panel-head">Eventos do perímetro <span className="pulse" /></div>
          <div className="mk-panel-row">
            <span className="dot coral" />
            <div><strong>Bloqueado pelo WAF</strong><small>POST /rest/user/login · 2804:14d:aea0:4564::1000</small></div>
            <em className="bad">403 · waf:rule_100001</em>
          </div>
          <div className="mk-panel-row">
            <span className="dot teal" />
            <div><strong>Caiu no honeypot</strong><small>GET /.env · 203.0.113.7</small></div>
            <em>IP marcado · 24h</em>
          </div>
          <div className="mk-panel-row">
            <span className="dot" />
            <div><strong>Tráfego permitido</strong><small>GET /rest/products/search?q=apple · 2804:14d:aea0:4564::1000</small></div>
            <em className="good">200</em>
          </div>
        </div>
      </section>

      <section className="mk-section" id="decepcao">
        <SectionHead eyebrow="DECEPÇÃO ATIVA" title="Quem varre caminhos sensíveis recebe uma porta falsa." description="Requisições a /admin, /.env, /.git e similares não são navegação legítima. Em vez de um erro seco, o DurtWall pode responder com uma isca que imita o formato da sua aplicação e carrega um honeytoken." />
        <div className="mk-examples">
          <div>
            <p className="mk-example-label">GET /.env · resposta de isca</p>
            <pre className="mk-code">{`{
  "data": { "id": "", "status": "ok", "type": ".env" },
  "durtone_honeytoken": "abuse_7f3d9c2a1..."
}`}</pre>
          </div>
          <div>
            <p className="mk-example-label">Se o token for usado em algum lugar</p>
            <div className="mk-panel-card">
              <div className="mk-panel-head">Alerta de honeytoken</div>
              <div className="mk-panel-row">
                <span className="dot coral" />
                <div><strong>Honeytoken utilizado</strong><small>origem: callback externo · 203.0.113.7</small></div>
                <em className="bad">investigar</em>
              </div>
            </div>
            <p className="mk-note">O honeypot é uma camada a mais de inteligência. Ele não substitui as demais proteções e nenhum sistema garante identificar todo atacante.</p>
          </div>
        </div>
      </section>

      <section className="mk-section mint" id="modos">
        <SectionHead eyebrow="MODOS DE OPERAÇÃO" title="Você decide o nível de intervenção." />
        <div className="mk-cards">
          <article><h3>Monitorar</h3><p>Veja o que seria bloqueado antes de ativar a proteção.</p></article>
          <article><h3>Bloquear</h3><p>Aplique as regras de proteção ao tráfego.</p></article>
          <article><h3>Stealth</h3><p>Origens bloqueadas recebem uma resposta vazia em vez de um bloqueio explícito.</p></article>
        </div>
      </section>

      <section className="mk-section">
        <SectionHead eyebrow="ECOSSISTEMA" title="O DurtWall conversa com o resto da plataforma." description="Os eventos bloqueados alimentam a correlação com identidades (DurtScope), e o formato real dos endpoints (DurtShield) torna as respostas de isca mais convincentes." />
        <div className="mk-crosslinks">
          <Link href="/durtshield">Descobrir minha superfície de API <ArrowUpRight size={14} /></Link>
          <Link href="/durtscope">Avaliar minhas identidades <ArrowUpRight size={14} /></Link>
        </div>
      </section>

      <section className="landing-cta">
        <div>
          <p className="eyebrow">COMECE MONITORANDO</p>
          <h2>Proteger minha aplicação.</h2>
          <p>Aponte o DNS, observe em modo monitor e ative o bloqueio quando confiar nos resultados.</p>
        </div>
        <Link className="landing-primary" href="/dashboard">Começar grátis <ArrowUpRight size={16} /></Link>
      </section>

      <MarketingFooter />
    </main>
  );
}
