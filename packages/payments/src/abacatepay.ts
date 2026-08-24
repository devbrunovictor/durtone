/**
 * Thin client for AbacatePay (https://docs.abacatepay.com) - a Brazilian PIX-first payment
 * gateway, picked over Polar/Lemon Squeezy for DurtOne's billing because it charges a flat
 * R$0.80/transaction with no monthly fee (vs. their ~5%+$0.50 per transaction), which matters a
 * lot for a "quase zero custo" SMB SaaS. Plain fetch, no vendor SDK, matching how every other
 * external integration in this repo (cloud-providers, identity-providers) talks to its provider -
 * one less dependency to trust the version/shape of.
 *
 * Built from AbacatePay's public docs, not verified against a live account (no AbacatePay
 * merchant account exists for this project yet) - same caveat as apps/api/src/flyCerts.ts's Fly
 * certificate integration when it was first written. The base path/response shape may need a
 * small adjustment once tested against a real API key; the `raw` field on results keeps
 * whatever AbacatePay actually returned so that's fixable without losing information.
 */

const ABACATEPAY_API_BASE = process.env.ABACATEPAY_API_BASE_URL ?? 'https://api.abacatepay.com';

export class AbacatePayError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

type Envelope<T> = { data: T | null; error: string | null; success: boolean };

async function request<T>(apiKey: string, path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${ABACATEPAY_API_BASE}${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json', ...init.headers },
  });
  const body = (await response.json().catch(() => null)) as Envelope<T> | null;
  if (!response.ok || !body?.success) {
    throw new AbacatePayError(body?.error ?? `AbacatePay request failed: HTTP ${response.status}`, response.status);
  }
  if (body.data === null) throw new AbacatePayError('AbacatePay returned an empty response', response.status);
  return body.data;
}

export type SubscriptionCheckout = {
  id: string;
  url: string;
  status: 'PENDING' | 'EXPIRED' | 'CANCELLED' | 'PAID' | 'REFUNDED';
  amount: number;
  customerId: string | null;
};

/**
 * Creates a hosted checkout page for a tenant to subscribe to one plan. `productId` must already
 * exist in the AbacatePay dashboard (their product catalog isn't something this code can create -
 * it's configured once, manually, with a real merchant account) with a billing cycle set.
 */
export async function createSubscriptionCheckout(apiKey: string, input: { productId: string; externalId: string; completionUrl?: string; customerId?: string }): Promise<SubscriptionCheckout> {
  return request<SubscriptionCheckout>(apiKey, '/subscriptions/create', {
    method: 'POST',
    body: JSON.stringify({
      items: [{ id: input.productId, quantity: 1 }],
      externalId: input.externalId,
      completionUrl: input.completionUrl,
      customerId: input.customerId,
      methods: ['PIX'],
    }),
  });
}

export type SubscriptionStatus = {
  id: string;
  customerId: string | null;
  amount: number;
  status: 'PENDING' | 'EXPIRED' | 'CANCELLED' | 'PAID' | 'REFUNDED' | 'ACTIVE';
};

export async function getSubscription(apiKey: string, subscriptionId: string): Promise<SubscriptionStatus> {
  return request<SubscriptionStatus>(apiKey, `/subscriptions/get?id=${encodeURIComponent(subscriptionId)}`);
}

export async function cancelSubscription(apiKey: string, subscriptionId: string): Promise<void> {
  await request<unknown>(apiKey, '/subscriptions/cancel', { method: 'POST', body: JSON.stringify({ id: subscriptionId }) });
}

/**
 * Registers DurtOne's webhook endpoint with AbacatePay. `secret` should be embedded in
 * `endpoint`'s own query string (e.g. `?secret=<random>`), not relied on as a header AbacatePay
 * might send back - their docs describe `secret` only as "your key to authenticate our webhook"
 * without documenting a signature header, so a self-chosen query-string secret is the one
 * verification mechanism guaranteed to work regardless of what (if anything) they echo back.
 */
export async function registerWebhook(apiKey: string, input: { name: string; endpoint: string; secret: string; events: string[] }): Promise<{ id: string }> {
  return request<{ id: string }>(apiKey, '/webhooks/create', { method: 'POST', body: JSON.stringify(input) });
}

export const ABACATEPAY_SUBSCRIPTION_EVENTS = ['subscription.completed', 'subscription.cancelled', 'subscription.renewed', 'subscription.trial_started'] as const;
