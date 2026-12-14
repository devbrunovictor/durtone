/**
 * Presidio client — anonimização de PII com o Microsoft Presidio.
 *
 * O Presidio é uma biblioteca Python (analyzer + anonymizer). Em produção o
 * DurtOne roda o Presidio como sidecar (container) expondo a REST API e a API
 * delega para cá via `PRESIDIO_URL`. Quando o sidecar não está configurado,
 * o DurtMask usa a engine própria (durtmask.ts) como fallback.
 *
 * Referência da REST API do Presidio:
 *   POST /analyze    { text, language }                 -> [{ entity_type, start, end, score }]
 *   POST /anonymize  { text, analyzer_results, anonymizers } -> { text }
 */

import { handleAnonymize, type AnonymizeResponse, type PiiCategory } from './durtmask';

const PRESIDIO_URL = process.env.PRESIDIO_URL ?? '';
// O Presidio separa Analyzer e Anonymizer em serviços distintos. O anonymizer
// roda num segundo container (mcr.microsoft.com/presidio-anonymizer) - se
// PRESIDIO_ANONYMIZER_URL não for definido, assume o mesmo host na porta 9001.
const PRESIDIO_ANONYMIZER_URL = process.env.PRESIDIO_ANONYMIZER_URL ?? (PRESIDIO_URL ? PRESIDIO_URL.replace(/:9000$/, ':9001') : '');
const PRESIDIO_LANGUAGE = process.env.PRESIDIO_LANGUAGE ?? 'pt';
// Quando o Presidio identifica um tipo de PII, qual valor fictício usar na
// substituição. Pode ser "redact" (remove) ou um valor fixo por tipo.
const PRESIDIO_DEFAULT_OPERATOR = process.env.PRESIDIO_DEFAULT_OPERATOR ?? 'replace';

type PresidioAnalyzerResult = {
  entity_type: string;
  start: number;
  end: number;
  score: number;
};

type PresidioAnonymizeResponse = { text: string };

export function isPresidioConfigured(): boolean {
  return Boolean(PRESIDIO_URL);
}

/** Consulta o Presidio Analyzer para detectar PII em um texto. */
async function analyze(text: string): Promise<PresidioAnalyzerResult[]> {
  const response = await fetch(`${PRESIDIO_URL}/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, language: PRESIDIO_LANGUAGE }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new Error(`presidio analyze failed: ${response.status}`);
  const data = (await response.json()) as PresidioAnalyzerResult[];
  return Array.isArray(data) ? data : [];
}

/** Aplica os operadores de anonimização sobre o texto, usando os resultados do analyzer. */
async function anonymize(text: string, analyzerResults: PresidioAnalyzerResult[]): Promise<string> {
  const anonymizers: Record<string, { type: string; new_value?: string }> = {};
  for (const result of analyzerResults) {
    const entity = result.entity_type;
    if (anonymizers[entity]) continue;
    if (PRESIDIO_DEFAULT_OPERATOR === 'redact') {
      anonymizers[entity] = { type: 'redact' };
    } else if (entity === 'EMAIL_ADDRESS') {
      anonymizers[entity] = { type: 'replace', new_value: 'anonimo@exemplo.com' };
    } else if (entity === 'PHONE_NUMBER') {
      anonymizers[entity] = { type: 'replace', new_value: '(11) 90000-0000' };
    } else if (entity === 'PERSON') {
      anonymizers[entity] = { type: 'replace', new_value: '[PESSOA]' };
    } else if (entity === 'DATE_TIME') {
      anonymizers[entity] = { type: 'replace', new_value: '[DATA]' };
    } else {
      anonymizers[entity] = { type: 'replace', new_value: `[${entity}]` };
    }
  }
  const response = await fetch(`${PRESIDIO_ANONYMIZER_URL}/anonymize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, analyzer_results: analyzerResults, anonymizers }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new Error(`presidio anonymize failed: ${response.status}`);
  const data = (await response.json()) as PresidioAnonymizeResponse;
  return data.text;
}

/**
 * Anonimiza um texto de ponta a ponta usando o Presidio quando configurado.
 * Recursivamente anonimiza valores string em JSON. Em qualquer falha do
 * Presidio (timeout, indisponível, 5xx) cai para a engine própria — o
 * serviço nunca fica inoperante por causa do sidecar.
 */
export async function anonymizeWithPresidio(request: { text?: string; json?: Record<string, unknown>; mode: 'mask' | 'fake' | 'redact' }): Promise<AnonymizeResponse> {
  // Sem sidecar configurado, usa a engine própria.
  if (!isPresidioConfigured()) return handleAnonymize(request);

  try {
    if (request.json) {
      // 1. Presidio para o que ele conhece (email, telefone, pessoa)
      let result = await anonymizeJsonValue(request.json);
      // 2. Complementa com engine própria para CPF/CNPJ/RG/CEP que Presidio não reconhece
      // Serializa o resultado do Presidio, passa pela engine local, e volta pra JSON
      const serialized = JSON.stringify(result);
      const localResult = handleAnonymize({ text: serialized, mode: request.mode });
      result = JSON.parse(localResult.result as string);
      const allStats = { piiDetected: localResult.stats.piiDetected, categories: localResult.stats.categories, mode: 'hybrid' as const };
      const warnings = localResult.stats.piiDetected === 0 ? ['Nenhum PII detectado.'] : [];
      return { result, stats: allStats, warnings };
    }
    if (request.text) {
      // 1. Presidio para padrões internacionais
      const analyzed = await analyze(request.text);
      const presidioText = analyzed.length ? await anonymize(request.text, analyzed) : request.text;
      const presidioCategories = [...new Set(analyzed.map((r) => r.entity_type))] as PiiCategory[];
      // 2. Engine própria complementar para CPF/CNPJ/RG/CEP
      const localResult = handleAnonymize({ text: presidioText, mode: request.mode });
      const allCategories = [...new Set([...presidioCategories, ...localResult.stats.categories])];
      return {
        result: localResult.result,
        stats: { piiDetected: localResult.stats.piiDetected + analyzed.length, categories: allCategories, mode: 'hybrid' },
        warnings: allCategories.length === 0 ? ['Nenhum PII detectado.'] : [],
      };
    }
    return handleAnonymize(request);
  } catch (error) {
    // Sidecar indisponível — fallback transparente para a engine própria.
    const fallback = handleAnonymize(request);
    fallback.warnings = [`Presidio indisponível (${error instanceof Error ? error.message : 'erro'}), usando engine local.`];
    return fallback;
  }
}

async function anonymizeJsonValue(value: unknown): Promise<unknown> {
  if (typeof value === 'string') {
    const analyzed = await analyze(value);
    return analyzed.length ? anonymize(value, analyzed) : value;
  }
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const item of value) out.push(await anonymizeJsonValue(item));
    return out;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      out[key] = await anonymizeJsonValue(val);
    }
    return out;
  }
  return value;
}

/** Conta entidades no texto serializado (apenas para stats do JSON). */
function countMatches(text: string) {
  const count = (text.match(/\[[A-Z_]+\]/g) ?? []).length;
  const categories = [...new Set(text.match(/\[[A-Z_]+\]/g) ?? [])].map((c) => c.slice(1, -1));
  return { count, categories };
}
