/**
 * Dark Web Monitor — integração com feeds de inteligência de ameaças.
 *
 * Em produção, o DurtOne consome um feed de vazamentos via HTTP(S):
 *   - `DARKWEB_FEED_URL`   : endpoint do feed (JSON) — ex.: URL de um serviço de TI
 *   - `DARKWEB_API_KEY`    : chave de autenticação (Bearer) se o feed exigir
 *   - `DARKWEB_POLL_MS`    : intervalo de polling (padrão 15 min)
 *
 * Formato esperado do feed (adaptável via `DARKWEB_FEED_PATH`):
 *   { "items": [ { "source": "...", "severity": "high", "title": "...",
 *                  "description": "...", "data_types": ["cpf","email"],
 *                  "matched_domains": [...], "matched_emails": [...],
 *                  "first_seen": "ISO-8601" } ] }
 *
 * Quando o feed não está configurado (dev), os seeds mock são usados para o
 * painel continuar demonstrável — mas em produção a configuração real é
 * obrigatória para o painel de vazamentos ter dados verdadeiros.
 */

import { ingestLeak, listLeaks, type LeakEntry } from './durtmask';

const FEED_URL = process.env.DARKWEB_FEED_URL ?? '';
const FEED_API_KEY = process.env.DARKWEB_API_KEY ?? '';
const FEED_POLL_MS = Number(process.env.DARKWEB_POLL_MS ?? 15 * 60 * 1000);

let lastPollAt = 0;
let pollError: string | null = null;
let pollInFlight = false;

export function isDarkWebFeedConfigured(): boolean {
  return Boolean(FEED_URL);
}

export function darkWebStatus() {
  return {
    configured: isDarkWebFeedConfigured(),
    feedUrl: FEED_URL || null,
    lastPollAt: lastPollAt ? new Date(lastPollAt).toISOString() : null,
    pollError,
    pollIntervalMs: FEED_POLL_MS,
    entries: listLeaks().length,
  };
}

/** Normaliza um item do feed para LeakEntry. Aceita snake_case e camelCase. */
function normalizeItem(raw: Record<string, unknown>): Omit<LeakEntry, 'id' | 'firstSeenAt'> & { firstSeenAt?: string } {
  const str = (value: unknown): string => (typeof value === 'string' ? value : '');
  const arr = (value: unknown): string[] => Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
  const severity = str(raw.severity).toLowerCase();
  return {
    source: str(raw.source) || 'darkweb/feed',
    severity: ['critical', 'high', 'medium', 'low'].includes(severity) ? severity as LeakEntry['severity'] : 'medium',
    title: str(raw.title) || 'Vazamento detectado',
    description: str(raw.description ?? raw.summary),
    dataTypes: arr(raw.data_types ?? raw.dataTypes),
    status: 'new',
    matchedDomains: arr(raw.matched_domains ?? raw.matchedDomains),
    matchedEmails: arr(raw.matched_emails ?? raw.matchedEmails),
    firstSeenAt: str(raw.first_seen ?? raw.firstSeenAt) || undefined,
  };
}

/** Busca uma página do feed e ingere os itens. */
export async function pollDarkWebFeed(): Promise<{ ingested: number; skipped: number }> {
  if (!isDarkWebFeedConfigured() || pollInFlight) return { ingested: 0, skipped: 0 };
  pollInFlight = true;
  try {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (FEED_API_KEY) headers.Authorization = `Bearer ${FEED_API_KEY}`;
    const response = await fetch(FEED_URL, { headers, signal: AbortSignal.timeout(20_000) });
    if (!response.ok) throw new Error(`feed HTTP ${response.status}`);
    const data = (await response.json()) as Record<string, unknown>;
    const items = Array.isArray(data.items) ? data.items : Array.isArray(data) ? data : [];
    // Chave composta para dedup: source + title + domínios matching.
    // Evita re-ingestão quando o mesmo leak aparece com título ligeiramente diferente.
    const existingKeys = new Set(listLeaks().map((l) => `${l.source}::${l.title}::${l.matchedDomains.sort().join(',')}`));
    let ingested = 0;
    let skipped = 0;
    for (const item of items) {
      if (!item || typeof item !== 'object') { skipped += 1; continue; }
      const normalized = normalizeItem(item as Record<string, unknown>);
      const dedupKey = `${normalized.source}::${normalized.title}::${normalized.matchedDomains.sort().join(',')}`;
      if (existingKeys.has(dedupKey)) { skipped += 1; continue; }
      ingestLeak(normalized);
      existingKeys.add(dedupKey);
      ingested += 1;
    }
    lastPollAt = Date.now();
    pollError = null;
    return { ingested, skipped };
  } catch (error) {
    pollError = error instanceof Error ? error.message : 'feed poll failed';
    return { ingested: 0, skipped: 0 };
  } finally {
    pollInFlight = false;
  }
}

// Polling periódico com catch explícito (LEARN-BACKEND-005).
if (isDarkWebFeedConfigured()) {
  setInterval(() => {
    pollDarkWebFeed().catch((error) => {
      pollError = error instanceof Error ? error.message : 'feed poll failed';
    });
  }, Math.max(FEED_POLL_MS, 60_000));
}
