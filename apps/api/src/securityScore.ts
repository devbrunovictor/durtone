export type SecurityScoreInput = {
  waf: {
    totalRequests: number;
    blockedRequests: number;
    errorRequests: number;
    mode: string;
  };
  cspm: {
    postureScore: number;
    totalChecks: number;
  };
  itdr: {
    totalIdentities: number;
    highRiskIdentities: number;
    staleIdentities: number;
  };
};

export type SecurityScore = {
  score: number;
  configured: boolean;
  components: {
    waf: number;
    cspm: number;
    itdr: number;
  };
  weights: {
    waf: number;
    cspm: number;
    itdr: number;
  };
};

function bounded(value: number) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

export function calculateSecurityScore(input: SecurityScoreInput): SecurityScore {
  // NOT "% of traffic blocked" - that would score a WAF WORSE the more legitimate traffic it
  // correctly lets through, and BETTER the more it blocks (even wrongly). A healthy deployment
  // blocks only a small minority of real-world traffic; the block count is a function of how much
  // an attacker happens to be probing you, not of how good the WAF is. What actually reflects
  // efficacy: is it actively enforcing (mode 'block', not just 'monitor', which observes but never
  // stops anything), and is Coraza inspection itself failing on requests ('waf_error' reason)? A
  // WAF that's enforcing and inspecting without errors is doing its job regardless of block volume.
  const wafErrorRate = input.waf.totalRequests === 0 ? 0 : input.waf.errorRequests / input.waf.totalRequests;
  const wafBaseline = input.waf.mode === 'block' ? 100 : 50;
  const waf = input.waf.totalRequests === 0 ? 100 : bounded(wafBaseline * (1 - wafErrorRate));
  const cspm = bounded(input.cspm.postureScore);
  const identityRiskRate = input.itdr.totalIdentities === 0
    ? 0
    : (input.itdr.highRiskIdentities + input.itdr.staleIdentities) / input.itdr.totalIdentities;
  const itdr = bounded(100 - identityRiskRate * 100);
  const weights = { waf: 0.4, cspm: 0.3, itdr: 0.3 };
  // Nenhum pilar tem qualquer dado real ainda - o score combinado (que sempre daria 100, "risco
  // baixo", pra um tenant que não configurou nada) fica melhor representado como "não
  // configurado" do que como qualquer número, que enganaria pra um lado ou outro.
  const configured = input.waf.totalRequests > 0 || input.cspm.totalChecks > 0 || input.itdr.totalIdentities > 0;

  return {
    score: bounded(waf * weights.waf + cspm * weights.cspm + itdr * weights.itdr),
    configured,
    components: { waf, cspm, itdr },
    weights,
  };
}
