/**
 * Best-effort Slack/Teams-style webhook POST ({"text": "..."}), the same payload shape
 * apps/durtwall's discovery.go sendShadowAlerts already uses for Shadow API alerts. Never throws -
 * a broken/unreachable webhook shouldn't fail whatever real work triggered the alert.
 *
 * Inclui retry com exponential backoff (3 tentativas) e rate limit por tenant
 * para evitar spam se o honeypot disparar muitos alertas.
 */

// Rate limit por tenant: no máximo 10 alertas por minuto
const ALERT_COOLDOWN_MS = 60_000;
const MAX_ALERTS_PER_WINDOW = 10;
const tenantAlerts = new Map<string, number[]>();

function isThrottled(tenantId: string): boolean {
  const now = Date.now();
  const timestamps = tenantAlerts.get(tenantId) ?? [];
  // Remove timestamps fora da janela
  const recent = timestamps.filter((t) => now - t < ALERT_COOLDOWN_MS);
  tenantAlerts.set(tenantId, recent);
  return recent.length >= MAX_ALERTS_PER_WINDOW;
}

function recordAlert(tenantId: string) {
  const timestamps = tenantAlerts.get(tenantId) ?? [];
  timestamps.push(Date.now());
  tenantAlerts.set(tenantId, timestamps);
}

export async function sendWebhookAlert(url: string, text: string, tenantId = 'unknown') {
  if (isThrottled(tenantId)) {
    console.warn(`webhook alert throttled for tenant ${tenantId} (${MAX_ALERTS_PER_WINDOW}/min)`);
    return;
  }

  const maxRetries = 3;
  for (let attempt = 0; attempt < maxRetries; attempt++) {
    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text }),
        signal: AbortSignal.timeout(10_000),
      });
      if (response.ok) {
        recordAlert(tenantId);
        return;
      }
      // Retry em erros 5xx (transientes), não em 4xx (permanentes)
      if (response.status < 500) {
        console.error(`webhook alert failed (non-retryable): HTTP ${response.status}`);
        recordAlert(tenantId);
        return;
      }
    } catch (error) {
      // Retry em erros de rede/timeout
      if (attempt === maxRetries - 1) {
        console.error(`webhook alert failed after ${maxRetries} attempts: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    // Exponential backoff: 500ms, 1s, 2s
    if (attempt < maxRetries - 1) {
      await new Promise((resolve) => setTimeout(resolve, 500 * 2 ** attempt));
    }
  }
  recordAlert(tenantId);
}
