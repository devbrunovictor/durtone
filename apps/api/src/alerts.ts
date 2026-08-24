/**
 * Best-effort Slack/Teams-style webhook POST ({"text": "..."}), the same payload shape
 * apps/durtwall's discovery.go sendShadowAlerts already uses for Shadow API alerts. Never throws -
 * a broken/unreachable webhook shouldn't fail whatever real work triggered the alert.
 */
export async function sendWebhookAlert(url: string, text: string) {
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    });
    if (!response.ok) {
      console.error(`webhook alert failed: HTTP ${response.status}`);
    }
  } catch (error) {
    console.error(`webhook alert failed: ${error instanceof Error ? error.message : String(error)}`);
  }
}
