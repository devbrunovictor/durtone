import { z } from 'zod';

const callbackSchema = z.object({
  token: z.string().min(1).max(4096),
  source: z.string().max(512).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

export type HoneytokenEvent = z.infer<typeof callbackSchema> & { receivedAt: string };

const events: HoneytokenEvent[] = [];

export function recordHoneytokenCallback(payload: unknown) {
  const event = { ...callbackSchema.parse(payload), receivedAt: new Date().toISOString() };
  events.push(event);
  if (events.length > 1000) events.shift();
  return event;
}

export function listHoneytokenCallbacks() {
  return [...events].reverse();
}

/**
 * The bait token DurtWall injects (see apps/durtwall/deception.go's honeytokenValueFor) is
 * JWT-shaped: header.payload.signature, where payload is base64url of {"tid":"<tenantId>"}. This
 * decodes just enough to recover which tenant's decoy fired - without this, a callback has no way
 * to know who to alert, since a single hardcoded bait value could never be traced to a tenant.
 */
export function decodeHoneytokenTenantId(token: string): string | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const json = Buffer.from(parts[1] ?? '', 'base64url').toString('utf8');
    const payload = JSON.parse(json) as { tid?: unknown };
    return typeof payload.tid === 'string' && payload.tid ? payload.tid : null;
  } catch {
    return null;
  }
}