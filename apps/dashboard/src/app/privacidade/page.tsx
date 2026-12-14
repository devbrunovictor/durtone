import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = {
  title: "Política de Privacidade — DurtOne",
  description: "Política de Privacidade da plataforma DurtOne — LGPD, dados pessoais e direitos do titular.",
};

export default function PoliticaDePrivacidadePage() {
  return (
    <div className="content" style={{ maxWidth: 720 }}>
      <div className="notice error" style={{ margin: "20px 0", padding: "14px 18px", background: "#fff1f0", border: "1px solid #ffccc7", borderRadius: 8 }}>
        <strong>[RASCUNHO — este texto ainda não foi revisado pelo jurídico. Não use como política
        de privacidade vinculante em produção antes da revisão.]</strong>
      </div>

      <p style={{ marginBottom: 6 }}><Link href="/" style={{ color: "#087f73", fontSize: 13 }}>← Voltar para o DurtOne</Link></p>
      <h1>Política de Privacidade — DurtOne</h1>
      <p className="muted">Versão rascunho 1 — setembro de 2026</p>

      <p>Esta Política de Privacidade descreve como a <strong>[RAZÃO SOCIAL DA EMPRESA]</strong>
      (&ldquo;Operadora&rdquo;) coleta, usa, armazena e protege os dados pessoais tratados por
      meio da plataforma DurtOne, em conformidade com a Lei Geral de Proteção de Dados Pessoais
      (LGPD — Lei nº 13.709/2018).</p>

      <h2>1. Controladora</h2>
      <p><strong>[RAZÃO SOCIAL DA EMPRESA]</strong><br />
      CNPJ: <strong>[NÚMERO DO CNPJ]</strong><br />
      Endereço: <strong>[ENDEREÇO COMERCIAL]</strong><br />
      E-mail para contato LGPD: <strong>[E-MAIL DO DPO]</strong></p>

      <h2>2. Dados pessoais tratados</h2>
      <p>A Operadora trata os seguintes dados pessoais, conforme a origem:</p>

      <h3>2.1. Dados fornecidos pelo Titular</h3>
      <ul>
        <li><strong>Criação do workspace:</strong> nome completo ou razão social, CPF ou CNPJ, país, e-mail, senha (armazenada com hash criptográfico).</li>
        <li><strong>Convite de usuários:</strong> nome e e-mail dos usuários convidados.</li>
        <li><strong>Configuração de provedores:</strong> credenciais de acesso a contas cloud (AWS, Azure, GCP) e provedores de identidade (Keycloak, Okta, Google Workspace) — chaves de API, tokens OAuth, client secrets. Estes dados são armazenados criptografados e usados exclusivamente para o funcionamento dos módulos DurtGuardian e DurtScope.</li>
        <li><strong>Informações de pagamento:</strong> a Operadora <strong>não armazena</strong> dados de cartão de crédito ou instrumentos de pagamento. O processamento é realizado por operadora de pagamento terceira (subprocessadora).</li>
      </ul>

      <h3>2.2. Dados gerados pelo uso do Serviço</h3>
      <ul>
        <li><strong>Logs de tráfego (DurtWall):</strong> IP de origem, cabeçalhos HTTP, corpo de requisição (apenas o necessário para inspeção WAF), data e hora, regra WAF acionada, ação tomada (bloqueio/monitor).</li>
        <li><strong>Endpoints descobertos (DurtShield):</strong> método HTTP, caminho, parâmetros de consulta, tipo de conteúdo e headers de resposta.</li>
        <li><strong>Configuração de nuvem (DurtGuardian):</strong> recursos cloud, políticas IAM, configurações de segurança dos ambientes conectados.</li>
        <li><strong>Dados de identidade (DurtScope):</strong> nome, e-mail, grupos, papel, última atividade, provedor de origem (Keycloak, Okta etc.).</li>
        <li><strong>Eventos de honeypot:</strong> IP do atacante, caminho acessado, timestamp, honeytoken gerado (se aplicável).</li>
      </ul>

      <h3>2.3. Dados de navegação</h3>
      <p>Coletamos dados de navegação no site institucional e no dashboard (páginas acessadas, tempo de sessão, interações) para fins de melhoria da experiência. Esses dados são anonimizados quando possível.</p>

      <h2>3. Finalidades e bases legais</h2>
      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13, marginTop: 16 }}>
        <thead>
          <tr style={{ borderBottom: "1px solid #d8e2df" }}>
            <th style={{ textAlign: "left", padding: "8px 10px" }}>Finalidade</th>
            <th style={{ textAlign: "left", padding: "8px 10px" }}>Base legal (LGPD)</th>
          </tr>
        </thead>
        <tbody>
          <tr style={{ borderBottom: "1px solid #eef4f0" }}>
            <td style={{ padding: "8px 10px" }}>Prestação do Serviço, operação dos módulos e suporte</td>
            <td style={{ padding: "8px 10px" }}>Execução de contrato (art. 7º, V)</td>
          </tr>
          <tr style={{ borderBottom: "1px solid #eef4f0" }}>
            <td style={{ padding: "8px 10px" }}>Segurança e detecção de ameaças (WAF, honeypot, correlação)</td>
            <td style={{ padding: "8px 10px" }}>Legítimo interesse (art. 7º, IX e art. 10)</td>
          </tr>
          <tr style={{ borderBottom: "1px solid #eef4f0" }}>
            <td style={{ padding: "8px 10px" }}>Cobrança e faturamento</td>
            <td style={{ padding: "8px 10px" }}>Execução de contrato (art. 7º, V)</td>
          </tr>
          <tr style={{ borderBottom: "1px solid #eef4f0" }}>
            <td style={{ padding: "8px 10px" }}>Comunicação sobre alterações, incidentes e novidades</td>
            <td style={{ padding: "8px 10px" }}>Legítimo interesse (art. 7º, IX)</td>
          </tr>
          <tr style={{ borderBottom: "1px solid #eef4f0" }}>
            <td style={{ padding: "8px 10px" }}>Cumprimento de obrigação legal ou regulatória</td>
            <td style={{ padding: "8px 10px" }}>Obrigação legal (art. 7º, II)</td>
          </tr>
        </tbody>
      </table>

      <h2>4. Compartilhamento com terceiros</h2>
      <p>A Operadora compartilha dados pessoais com terceiros nas seguintes hipóteses:</p>
      <ul>
        <li><strong>Provedores de infraestrutura cloud:</strong> Supabase (PostgreSQL + Auth), Oracle Cloud (deploy dos módulos), Vercel (dashboard) — dados armazenados em servidores na região São Paulo (sa-east-1) ou Estados Unidos, conforme o serviço;</li>
        <li><strong>Processadora de pagamento:</strong> [NOME DA OPERADORA DE PAGAMENTO] — exclusivamente dados de transação, sem acesso ao conteúdo do workspace;</li>
        <li><strong>Autoridades competentes:</strong> mediante ordem judicial ou administrativa, na forma da lei.</li>
      </ul>
      <p>A Operadora não vende dados pessoais a terceiros.</p>

      <h2>5. Prazo de retenção</h2>
      <p>Os dados pessoais são retidos pelo período de vigência da assinatura e por 30 dias após o cancelamento, exceto:</p>
      <ul>
        <li>Logs de tráfego do DurtWall: retidos por 90 dias para fins de auditoria e correlação;</li>
        <li>Dados exigidos por obrigação legal ou regulatória: retidos pelo prazo definido na legislação aplicável;</li>
        <li>Dados anonimizados: retidos por prazo indeterminado. </li>
      </ul>

      <h2>6. Direitos do titular (LGPD)</h2>
      <p>O Titular dos dados pode exercer, a qualquer momento, os seguintes direitos:</p>
      <ul>
        <li>Confirmação da existência de tratamento;</li>
        <li>Acesso aos dados;</li>
        <li>Correção de dados incompletos, inexatos ou desatualizados;</li>
        <li>Anonimização, bloqueio ou eliminação de dados desnecessários, excessivos ou tratados em desconformidade com a LGPD;</li>
        <li>Portabilidade dos dados a outro fornecedor de serviço, observados os segredos comercial e industrial;</li>
        <li>Eliminação dos dados tratados com consentimento, exceto nas hipóteses de retenção legal;</li>
        <li>Informação sobre as entidades com as quais a Operadora compartilhou dados;</li>
        <li>Revogação do consentimento, quando aplicável;</li>
        <li>Oposição ao tratamento com base em legítimo interesse.</li>
      </ul>
      <p>Para exercer seus direitos, entre em contato pelo e-mail <strong>[E-MAIL DO DPO]</strong> ou pelo painel do workspace (seção Account). A Operadora responderá em até 15 dias úteis.</p>

      <h2>7. Segurança</h2>
      <p>A Operadora adota as seguintes medidas técnicas e organizacionais para proteção dos dados pessoais:</p>
      <ul>
        <li>Criptografia TLS 1.3 em trânsito e AES-256 em repouso;</li>
        <li>Controle de acesso baseado em papéis (RBAC) com autenticação via Supabase Auth;</li>
        <li>Auditoria contínua de acessos e alterações na plataforma;</li>
        <li>Segregação lógica entre workspaces (multi-tenancy por domínio/chave de tenant);</li>
        <li>Política de senhas fortes e sessão com expiração automática por inatividade.</li>
      </ul>

      <h2>8. Transferência internacional de dados</h2>
      <p>Alguns provedores utilizados pela Operadora (Supabase, Oracle Cloud, Vercel) podem armazenar dados em servidores localizados fora do Brasil. Nesses casos, a Operadora assegura que a transferência ocorre com base em cláusulas contratuais adequadas ou com fundamento nas exceções previstas no art. 33 da LGPD, incluindo a cooperação jurídica internacional e a proteção do legítimo interesse do Titular.</p>

      <h2>9. Encarregado de dados (DPO)</h2>
      <p>O encarregado de dados (Data Protection Officer) pode ser contatado pelos seguintes canais:</p>
      <p>
        <strong>E-mail:</strong> [E-MAIL DO DPO]<br />
        <strong>Endereço:</strong> [ENDEREÇO COMERCIAL]<br />
        <strong>Horário de atendimento:</strong> dias úteis, das 9h às 18h (horário de Brasília)
      </p>

      <h2>10. Cookies</h2>
      <p>O site DurtOne utiliza cookies estritamente necessários para o funcionamento do dashboard e da autenticação. Não utilizamos cookies de rastreamento ou publicidade sem consentimento prévio. O Titular pode gerenciar as preferências de cookies nas configurações do navegador.</p>

      <h2>11. Alterações desta Política</h2>
      <p>Esta Política pode ser alterada a qualquer momento. Alterações substantivas serão comunicadas ao Titular por e-mail ou por aviso no painel com 30 dias de antecedência.</p>

      <p style={{ marginTop: 40 }} className="muted">
        Dúvidas sobre esta Política de Privacidade? Entre em contato pelo e-mail <strong>[E-MAIL DO DPO]</strong>.
      </p>

      <p style={{ marginTop: 20 }}><Link href="/" style={{ color: "#087f73", fontSize: 13 }}>← Voltar para o DurtOne</Link></p>
    </div>
  );
}
