import { z } from 'zod';

/**
 * DurtOne's own plan names, mapped to AbacatePay product ids. The products themselves
 * (name/price/billing cycle) are configured once in the AbacatePay merchant dashboard with a real
 * account - not something this code creates - these env vars just point at the ones already
 * created there.
 */
export const PLAN_LABELS: Record<string, string> = {
  starter: 'Starter',
  pro: 'Pro',
};

export function planProductId(plan: string): string | undefined {
  if (plan === 'starter') return process.env.ABACATEPAY_PRODUCT_STARTER;
  if (plan === 'pro') return process.env.ABACATEPAY_PRODUCT_PRO;
  return undefined;
}

export const checkoutRequestSchema = z.object({
  plan: z.enum(['starter', 'pro']),
});

/**
 * AbacatePay's webhook payload shape isn't fully documented publicly - this parses defensively,
 * accepting either a nested {event, data} envelope or a flatter shape, and never throws on an
 * unrecognized shape (returns null instead) so an unexpected payload just gets ignored rather
 * than crashing the endpoint.
 */
export function parseBillingWebhookEvent(payload: unknown): { event: string; tenantId: string; subscriptionId: string; status: string; currentPeriodEnd?: string | null } | null {
  if (!payload || typeof payload !== 'object') return null;
  const body = payload as Record<string, unknown>;
  const event = typeof body.event === 'string' ? body.event : typeof body.type === 'string' ? body.type : null;
  const data = (body.data && typeof body.data === 'object' ? body.data : body) as Record<string, unknown>;
  const tenantId = typeof data.externalId === 'string' ? data.externalId : null;
  const subscriptionId = typeof data.id === 'string' ? data.id : null;
  const status = typeof data.status === 'string' ? data.status : '';
  // currentPeriodEnd pode vir como current_period_end, periodEnd, ou expiresAt
  const currentPeriodEnd = typeof data.current_period_end === 'string' ? data.current_period_end
    : typeof data.currentPeriodEnd === 'string' ? data.currentPeriodEnd
    : typeof data.periodEnd === 'string' ? data.periodEnd
    : typeof data.expiresAt === 'string' ? data.expiresAt
    : null;
  if (!event || !tenantId || !subscriptionId) return null;
  return { event, tenantId, subscriptionId, status, currentPeriodEnd };
}

const EVENT_STATUS: Record<string, string> = {
  'subscription.completed': 'active',
  'subscription.renewed': 'active',
  'subscription.trial_started': 'trialing',
  'subscription.cancelled': 'canceled',
};

export function statusForBillingEvent(event: string): string {
  return EVENT_STATUS[event] ?? 'unknown';
}
