import { z } from 'zod';

// 64KB is generous for hand-written SecLang (CRS itself is much larger, but that's not what a
// tenant writes here) while still bounding what gets shipped to every DurtWall poll response.
const MAX_CUSTOM_RULES_LENGTH = 65_536;

export const configSchema = z.object({
  // Empty is allowed here (unlike the WAF config form's own client-side `required`) so a tenant
  // can save custom rules alone before ever configuring an upstream - the two are independent
  // concerns sharing one PUT endpoint/table row. DurtWall itself already skips routing for any
  // tenant whose upstream doesn't parse as a real URL, empty string included.
  upstream: z.string().url().or(z.literal('')).refine((val) => {
    if (!val) return true;
    // Previne self-proxy loop: upstream não pode apontar para o próprio DurtOne
    try {
      const url = new URL(val);
      const hostname = url.hostname.toLowerCase();
      const blockedHosts = ['localhost', '127.0.0.1', '::1', '0.0.0.0'];
      if (blockedHosts.includes(hostname)) return false;
      // Bloqueia se a porta for a mesma do API (3000 por padrão)
      const apiPort = Number(process.env.PORT ?? 3000);
      if (url.port === String(apiPort) && (hostname === 'localhost' || hostname === '127.0.0.1')) return false;
      return true;
    } catch {
      return false;
    }
  }, { message: 'upstream cannot point to the DurtOne API itself (self-proxy loop)'}),
  mode: z.enum(['block', 'monitor']),
  alertWebhookUrl: z.string().url().or(z.literal('')).optional(),
  customRules: z.string().max(MAX_CUSTOM_RULES_LENGTH).optional(),
  // Modo do honeypot sintético (nunca proxy pro upstream real, ver apps/durtwall/honeypot.go):
  // 'dynamic' fabrica a resposta a partir do schema real dos endpoints descobertos pelo
  // DurtShield; 'static' usa o template abaixo, escrito à mão pelo admin do tenant.
  honeypotMode: z.enum(['dynamic', 'static']).optional(),
  honeypotStaticTemplate: z.object({
    status: z.number().int().min(100).max(599),
    body: z.string().max(MAX_CUSTOM_RULES_LENGTH),
  }).nullable().optional(),
  // TTL (segundos) de quanto tempo um IP fica bloqueado depois de cair num honeypot antes de
  // voltar a poder acessar endpoints reais. 5min-30dias.
  ipBlockTtlSeconds: z.number().int().min(300).max(2_592_000).optional(),
  // Escape hatch: paths que o tenant sabe serem legítimos mesmo batendo num marcador do
  // isOWASPProbe (ex.: um /admin de verdade da própria aplicação) - uma entrada por linha,
  // aceita "*" no final como prefixo. Nunca desliga os marcadores padrão, só isenta esses paths.
  probeWhitelist: z.string().max(MAX_CUSTOM_RULES_LENGTH).optional(),
});

export type WafConfig = z.infer<typeof configSchema>;

// Estado vazio de verdade - nao um singleton compartilhado. Cada tenant tem seu proprio config
// persistido em `configs`; isso e' so o valor mostrado antes do primeiro `PUT` daquele tenant.
export const DEFAULT_WAF_CONFIG: WafConfig = {
  upstream: '',
  mode: 'monitor',
  alertWebhookUrl: '',
  customRules: '',
  honeypotMode: 'dynamic',
  honeypotStaticTemplate: null,
  ipBlockTtlSeconds: 86400,
  probeWhitelist: '',
};
