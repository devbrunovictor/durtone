import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = {
  title: "Termos de Uso — DurtOne",
  description: "Termos de Uso da plataforma DurtOne — WAF, descoberta de APIs, CSPM e ITDR.",
};

export default function TermosDeUsoPage() {
  return (
    <div className="content" style={{ maxWidth: 720 }}>
      <div className="notice error" style={{ margin: "20px 0", padding: "14px 18px", background: "#fff1f0", border: "1px solid #ffccc7", borderRadius: 8 }}>
        <strong>[RASCUNHO — este texto ainda não foi revisado pelo jurídico. Não use como termo de
        uso vinculante em produção antes da revisão.]</strong>
      </div>

      <p style={{ marginBottom: 6 }}><Link href="/" style={{ color: "#087f73", fontSize: 13 }}>← Voltar para o DurtOne</Link></p>
      <h1>Termos de Uso — DurtOne</h1>
      <p className="muted">Versão rascunho 1 — setembro de 2026</p>

      <h2>1. Objeto</h2>
      <p>Estes Termos de Uso regulam o acesso e uso da plataforma DurtOne (&ldquo;Serviço&rdquo;),
      operada pela <strong>[RAZÃO SOCIAL DA EMPRESA]</strong> (&ldquo;Operadora&rdquo;),
      inscrita sob CNPJ <strong>[NÚMERO DO CNPJ]</strong>.</p>
      <p>O Serviço oferece funcionalidades modulares de segurança digital, incluindo:</p>
      <ul>
        <li><strong>DurtWall</strong> — firewall de aplicação web (WAF) com honeypot sintético e modo de monitoramento;</li>
        <li><strong>DurtShield</strong> — descoberta contínua de superfície de APIs e identificação de Shadow APIs;</li>
        <li><strong>DurtGuardian</strong> — gestão de postura de segurança em nuvem (CSPM) com detecção de drift;</li>
        <li><strong>DurtScope</strong> — detecção e resposta a ameaças de identidade (ITDR);</li>
        <li><strong>DurtMask</strong> — privacidade corporativa, navegação anônima e anonimização de dados;</li>
      </ul>

      <h2>2. Definições</h2>
      <ul>
        <li><strong>Workspace:</strong> ambiente isolado dentro da plataforma, associado a um único titular (pessoa física ou jurídica).</li>
        <li><strong>Titular:</strong> pessoa física ou jurídica que cria um workspace e aceita estes Termos.</li>
        <li><strong>Usuário:</strong> pessoa física autorizada pelo Titular a acessar o workspace.</li>
        <li><strong>Dados do cliente:</strong> todas as informações, logs, configurações e metadados inseridos pelo Titular ou gerados pelo Serviço em nome do Titular.</li>
        <li><strong>Honeytoken:</strong> credencial fictícia gerada pelo DurtWall com finalidade exclusiva de detecção de uso não autorizado.</li>
      </ul>

      <h2>3. Criação do workspace e conta</h2>
      <p>Ao criar um workspace, o Titular declara que leu, compreendeu e concorda com estes Termos e com a Política de Privacidade. O Titular é responsável por:</p>
      <ul>
        <li>Manter a exatidão dos dados cadastrais (nome, país, CNPJ/CPF, e-mail);</li>
        <li>Manter a confidencialidade das credenciais de acesso;</li>
        <li>Todo e qualquer uso do workspace sob sua conta, incluindo ações de usuários por ele autorizados;</li>
        <li>Notificar imediatamente a Operadora sobre uso não autorizado de sua conta.</li>
      </ul>

      <h2>4. Planos, pagamento e faturamento</h2>
      <p>O Serviço é oferecido em planos de assinatura mensal conforme descrito na página de Planos do site DurtOne. As características de cada plano (limites de requisições, domínios, endpoints, identidades, contas cloud e franquia DurtMask) estão publicadas no site e podem ser alteradas pela Operadora mediante comunicação prévia.</p>
      <p>O pagamento é processado por terceiro credenciado (operadora de pagamento). A Operadora não armazena dados de cartão de crédito ou instrumentos de pagamento. O não pagamento da fatura na data de vencimento pode resultar na suspensão imediata do acesso ao Serviço.</p>
      <p>O consumo acima da franquia do plano (&ldquo;excedentes&rdquo;) é faturado no ciclo de cobrança seguinte, conforme as tabelas de excedentes publicadas no site.</p>

      <h2>5. Cancelamento</h2>
      <p>O Titular pode cancelar a assinatura a qualquer momento pelo painel do workspace. O cancelamento é efetivado ao final do ciclo de cobrança vigente, sem direito a reembolso de valores proporcionais, salvo disposição legal em contrário.</p>
      <p>Após o cancelamento, os Dados do cliente permanecem armazenados por 30 dias para exportação. Após esse período, são removidos de forma irreversível, salvo obrigação legal de retenção.</p>

      <h2>6. Uso aceitável e restrições</h2>
      <p>O Titular concorda em não utilizar o Serviço para:</p>
      <ul>
        <li>Atividades ilícitas ou que violem a legislação brasileira;</li>
        <li>Distribuição de malware, phishing ou qualquer código malicioso;</li>
        <li>Tentativas de burlar, testar ou violar a segurança da plataforma DurtOne sem autorização prévia por escrito;</li>
        <li>Uso de honeytokens para finalidade diversa da detecção de uso não autorizado.</li>
      </ul>

      <h2>7. Propriedade intelectual</h2>
      <p>A plataforma DurtOne, seu código, design, marcas, documentação e demais ativos intelectuais são de propriedade exclusiva da Operadora. Este contrato não concede ao Titular qualquer direito de propriedade intelectual sobre o Serviço.</p>
      <p>Os Dados do cliente permanecem de propriedade exclusiva do Titular. A Operadora não utiliza Dados do cliente para finalidades próprias, salvo anonimização agregada para fins estatísticos e de melhoria do Serviço.</p>

      <h2>8. Confidencialidade e segurança</h2>
      <p>A Operadora emprega medidas técnicas e organizacionais adequadas para proteger os Dados do cliente contra acesso não autorizado, destruição, perda ou alteração, incluindo criptografia em trânsito (TLS 1.3) e em repouso, controles de acesso e auditoria contínua.</p>
      <p>O Titular reconhece que o DurtWall opera como proxy de borda e, portanto, todo o tráfego direcionado ao Serviço passa pela infraestrutura da Operadora, que processa temporariamente cabeçalhos e corpo das requisições para fins de inspeção WAF e descoberta de endpoints.</p>

      <h2>9. Disponibilidade e SLA</h2>
      <p>A Operadora emprega esforços comercialmente razoáveis para manter a disponibilidade do Serviço em 99,9% (noventa e nove vírgula nove por cento) ao mês, medido com base no tempo de resposta do endpoint de health check. O SLA não se aplica a:</p>
      <ul>
        <li>Janelas de manutenção programada comunicadas com 48 horas de antecedência;</li>
        <li>Indisponibilidade causada por terceiros (provedores de nuvem, certificados, DNS);</li>
        <li>Casos fortuitos ou de força maior;</li>
        <li>Ações ou omissões do Titular ou de terceiros autorizados por ele.</li>
      </ul>

      <h2>10. Limitação de responsabilidade</h2>
      <p>Em nenhuma hipótese a Operadora será responsável por danos indiretos, lucros cessantes ou perda de receita decorrentes do uso ou da impossibilidade de uso do Serviço, mesmo se alertada da possibilidade de tais danos. A responsabilidade total da Operadora em qualquer ação ou série de ações relacionadas a este contrato não excederá o valor total das taxas pagas pelo Titular nos 12 meses anteriores ao evento que deu origem à reclamação.</p>

      <h2>11. Rescisão</h2>
      <p>A Operadora pode rescindir este contrato imediatamente se o Titular violar disposições legais ou de segurança, ou se descumprir obrigações materiais destes Termos e não sanar o descumprimento em 15 dias após notificação.</p>
      <p>Em caso de rescisão por justa causa imputável ao Titular, não haverá devolução de valores pagos.</p>

      <h2>12. Alterações destes Termos</h2>
      <p>A Operadora pode alterar estes Termos a qualquer momento. Alterações substantivas serão comunicadas ao Titular com 30 dias de antecedência por e-mail ou por aviso no painel. O uso continuado do Serviço após a vigência das alterações constitui aceitação dos novos Termos.</p>

      <h2>13. Legislação e foro</h2>
      <p>Estes Termos são regidos pela legislação brasileira. Fica eleito o foro da comarca de <strong>[CIDADE — SÃO PAULO/SP]</strong> para dirimir quaisquer controvérsias decorrentes deste contrato, com renúncia expressa a qualquer outro, por mais privilegiado que seja.</p>

      <p style={{ marginTop: 40 }} className="muted">
        Dúvidas sobre estes Termos? Entre em contato pelo e-mail <strong>[E-MAIL DE CONTATO]</strong>.
      </p>

      <p style={{ marginTop: 20 }}><Link href="/" style={{ color: "#087f73", fontSize: 13 }}>← Voltar para o DurtOne</Link></p>
    </div>
  );
}
