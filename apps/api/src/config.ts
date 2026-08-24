import { z } from 'zod';

// 64KB is generous for hand-written SecLang (CRS itself is much larger, but that's not what a
// tenant writes here) while still bounding what gets shipped to every DurtWall poll response.
const MAX_CUSTOM_RULES_LENGTH = 65_536;

export const configSchema = z.object({
  // Empty is allowed here (unlike the WAF config form's own client-side `required`) so a tenant
  // can save custom rules alone before ever configuring an upstream - the two are independent
  // concerns sharing one PUT endpoint/table row. DurtWall itself already skips routing for any
  // tenant whose upstream doesn't parse as a real URL, empty string included.
  upstream: z.string().url().or(z.literal('')),
  mode: z.enum(['block', 'monitor']),
  alertWebhookUrl: z.string().url().or(z.literal('')).optional(),
  customRules: z.string().max(MAX_CUSTOM_RULES_LENGTH).optional(),
});

export type WafConfig = z.infer<typeof configSchema>;

// Estado vazio de verdade - nao um singleton compartilhado. Cada tenant tem seu proprio config
// persistido em `configs`; isso e' so o valor mostrado antes do primeiro `PUT` daquele tenant.
export const DEFAULT_WAF_CONFIG: WafConfig = {
  upstream: '',
  mode: 'monitor',
  alertWebhookUrl: '',
  customRules: '',
};
