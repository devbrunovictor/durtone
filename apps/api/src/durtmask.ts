/**
 * DurtMask — Módulo de Privacidade Corporativa
 *
 * Infraestrutura backend para:
 * 1. Anonimização de dados PII (CPF, CNPJ, e-mail, telefone, nomes)
 * 2. Proxy corporativo (configuração e status de egresso)
 * 3. Monitoramento de vazamentos (dark web / feeds)
 */

// ─── Tipos ───────────────────────────────────────────────────────────────

export type PiiCategory = 'cpf' | 'cnpj' | 'email' | 'phone' | 'name' | 'ip' | 'rg' | 'cep';

export type AnonymizeRequest = {
  text?: string;
  json?: Record<string, unknown>;
  mode: 'mask' | 'fake' | 'redact';
  preserveStructure?: boolean;
};

export type AnonymizeResponse = {
  result: unknown;
  stats: { piiDetected: number; categories: PiiCategory[]; mode: string };
  warnings?: string[];
};

export type ProxyConfig = {
  enabled: boolean;
  regions: string[];
  currentRegion: string;
  egressIp: string;
  egressIpv6: string;
  bandwidthUsed: number;
  bandwidthLimit: number;
  activeConnections: number;
  upstream: string;
  // Provider de proxy real: "brightdata" | "wireguard" | "none"
  provider: string;
  providerHost: string;
  providerPort: number;
  providerUsername: string;
  providerPassword: string;
  // Último IP de egresso verificado (preenchido pelo teste de conexão)
  lastVerifiedEgressIp: string;
  lastVerifiedAt: string | null;
};

export type LeakEntry = {
  id: string;
  source: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  description: string;
  dataTypes: string[];
  firstSeenAt: string;
  status: 'new' | 'investigating' | 'resolved' | 'false_positive';
  matchedDomains: string[];
  matchedEmails: string[];
};

// ─── Geradores de dados fictícios ────────────────────────────────────────

const FIRST_NAMES = ['Ana', 'Bruno', 'Carla', 'Diego', 'Eliane', 'Fábio', 'Gabriela', 'Heitor', 'Isabela', 'João', 'Karina', 'Lucas', 'Marina', 'Nelson', 'Olívia', 'Pedro', 'Rafaela', 'Sérgio', 'Tatiane', 'Ubirajara', 'Valéria', 'William'];
const LAST_NAMES = ['Silva', 'Santos', 'Oliveira', 'Souza', 'Lima', 'Pereira', 'Costa', 'Ferreira', 'Almeida', 'Nascimento', 'Araújo', 'Barbosa', 'Ribeiro', 'Rocha', 'Carvalho', 'Gomes', 'Martins', 'Melo', 'Cavalcanti', 'Dias', 'Teixeira', 'Moreira'];
const DOMAINS = ['exemplo.com', 'ficticio.com', 'empresa-teste.com.br', 'dados-anonimizados.com'];
const STREETS = ['Rua das Flores', 'Av. Paulista', 'Rua XV de Novembro', 'Rua da Consolação', 'Av. Brasil', 'Rua do Comércio', 'Rua Tiradentes', 'Av. Getúlio Vargas', 'Rua 7 de Setembro', 'Av. Rio Branco'];

function randomItem<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)]!;
}

function randomInt(min: number, max: number): number {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function padDigits(n: number, length: number): string {
  return String(n).padStart(length, '0');
}

function generateFakeCpf(): string {
  const base = Array.from({ length: 9 }, () => randomInt(0, 9));
  const d1 = base.reduce((acc, d, i) => acc + d * (10 - i), 0) * 10 % 11 % 10;
  const d2 = [...base, d1].reduce((acc, d, i) => acc + d * (11 - i), 0) * 10 % 11 % 10;
  return `${base.slice(0, 3).join('')}.${base.slice(3, 6).join('')}.${base.slice(6, 9).join('')}-${d1}${d2}`;
}

function generateFakeCnpj(): string {
  const base = Array.from({ length: 12 }, () => randomInt(0, 9));
  const d1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2].reduce((acc, w, i) => acc + base[i]! * w, 0) % 11;
  const d1v = d1 < 2 ? 0 : 11 - d1;
  const d2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2].reduce((acc, w, i) => acc + (i < 12 ? base[i]! : d1v) * w, 0) % 11;
  const d2v = d2 < 2 ? 0 : 11 - d2;
  return `${base.slice(0, 2).join('')}.${base.slice(2, 5).join('')}.${base.slice(5, 8).join('')}/${base.slice(8, 12).join('')}-${d1v}${d2v}`;
}

function generateFakeEmail(name: string): string {
  const clean = name.toLowerCase().replace(/\s+/g, '.');
  return `${clean}.${randomInt(100, 999)}@${randomItem(DOMAINS)}`;
}

function generateFakePhone(): string {
  return `(${randomInt(11, 99)}) ${randomInt(90000, 99999)}-${padDigits(randomInt(0, 9999), 4)}`;
}

function generateFakeName(): string {
  return `${randomItem(FIRST_NAMES)} ${randomItem(LAST_NAMES)}`;
}

function generateFakeCep(): string {
  return `${padDigits(randomInt(10000, 99999), 5)}-${padDigits(randomInt(100, 999), 3)}`;
}

function generateFakeRg(): string {
  return `${padDigits(randomInt(10, 99), 2)}.${padDigits(randomInt(100, 999), 3)}.${padDigits(randomInt(100, 999), 3)}-${randomItem(['0', '1', 'X'])}`;
}

// ─── Padrões de PII ──────────────────────────────────────────────────────

type PiiPattern = {
  name: PiiCategory;
  label: string;
  pattern: RegExp;
  mask: (match: string) => string;
  fake: (match: string) => string;
};

function maskBasic(match: string, showFirst = 2, showLast = 2): string {
  if (match.length <= showFirst + showLast + 3) return match[0]! + '***' + match[match.length - 1]!;
  return match.slice(0, showFirst) + '*'.repeat(Math.min(match.length - showFirst - showLast, 12)) + match.slice(-showLast);
}

const PII_PATTERNS: PiiPattern[] = [
  {
    name: 'cpf',
    label: 'CPF',
    // Formato: 000.000.000-00 ou 00000000000
    pattern: /(?<!\d)\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?!\d)/g,
    mask: (m) => `***.${m.replace(/[.-]/g, '').slice(3, 6)}.***-${m.replace(/[.-]/g, '').slice(-2)}`,
    fake: () => generateFakeCpf(),
  },
  {
    name: 'cnpj',
    label: 'CNPJ',
    pattern: /(?<!\d)\d{2}\.?\d{3}\.?\d{3}\/?\d{4}-?\d{2}(?!\d)/g,
    mask: (m) => `**.***.${m.replace(/[./-]/g, '').slice(5, 8)}/****-**`,
    fake: () => generateFakeCnpj(),
  },
  {
    name: 'email',
    label: 'E-mail',
    pattern: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
    mask: (m) => {
      const [local, domain] = m.split('@');
      return `${local![0]!}***@${domain}`;
    },
    fake: (m) => {
      const name = m.split('@')[0]!.replace(/[._]/g, ' ');
      return generateFakeEmail(name);
    },
  },
  {
    name: 'phone',
    label: 'Telefone',
    pattern: /(?:\+55\s?)?\(?\d{2}\)?\s?\d{4,5}-?\d{4}/g,
    mask: (m) => {
      const digits = m.replace(/[^\d]/g, '');
      if (digits.length >= 10) {
        return `(${digits.slice(0, 2)}) ****-${digits.slice(-4)}`;
      }
      return maskBasic(m, 1, 1);
    },
    fake: () => generateFakePhone(),
  },
  {
    name: 'name',
    label: 'Nome',
    pattern: /\b[A-ZÀ-Ú][a-zà-ú]+(?:\s+[A-ZÀ-Ú][a-zà-ú]+){1,3}\b/g,
    mask: (m) => {
      const parts = m.split(' ');
      if (parts.length <= 2) return `${parts[0]!} ${parts[1]![0]!}.`;
      return `${parts[0]!} ${parts[1]![0]!}. ${parts.slice(2).map(() => '***').join(' ')}`;
    },
    fake: () => generateFakeName(),
  },
  {
    name: 'ip',
    label: 'Endereço IP',
    pattern: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    mask: (m) => m.replace(/\.\d{1,3}$/, '.xxx'),
    fake: () => `${randomInt(10, 223)}.${randomInt(0, 255)}.${randomInt(0, 255)}.${randomInt(1, 254)}`,
  },
  {
    name: 'cep',
    label: 'CEP',
    pattern: /(?<!\d)\d{5}-?\d{3}(?!\d)/g,
    mask: (m) => `${m.replace(/[^-\d]/g, '').slice(0, 2)}***-${m.slice(-3)}`,
    fake: () => generateFakeCep(),
  },
  {
    name: 'rg',
    label: 'RG',
    pattern: /(?<!\d)\d{1,2}\.?\d{3}\.?\d{3}-?[\dX]{1}(?!\d)/g,
    mask: (m) => `**.***.${m.replace(/[.\-X\d]/g, '').slice(-3)}-${m.slice(-1)}`,
    fake: () => generateFakeRg(),
  },
];

// ─── Anonimizador ────────────────────────────────────────────────────────

function detectPii(text: string): { category: PiiCategory; match: string; index: number }[] {
  const found: { category: PiiCategory; match: string; index: number }[] = [];
  for (const pii of PII_PATTERNS) {
    let match: RegExpExecArray | null;
    while ((match = pii.pattern.exec(text)) !== null) {
      // Evita falsos positivos em números muito pequenos (nomes curtos)
      if (pii.name === 'name' && match[0].length < 6) continue;
      found.push({ category: pii.name, match: match[0], index: match.index });
    }
  }
  // Ordena por posição no texto
  found.sort((a, b) => a.index - b.index);
  return found;
}

function replacePii(text: string, mode: 'mask' | 'fake' | 'redact'): { result: string; stats: { piiDetected: number; categories: PiiCategory[] } } {
  const detected = detectPii(text);
  if (detected.length === 0) return { result: text, stats: { piiDetected: 0, categories: [] } };

  const categories = [...new Set(detected.map((d) => d.category))];
  const replacements = new Map<string, string>();

  for (const pii of PII_PATTERNS) {
    if (categories.includes(pii.name)) {
      // Re-aplica o pattern para substituir
      pii.pattern.lastIndex = 0;
    }
  }

  let result = text;
  for (const pii of PII_PATTERNS) {
    if (!categories.includes(pii.name)) continue;
    result = result.replace(pii.pattern, (match) => {
      if (replacements.has(match)) return replacements.get(match)!;
      let replacement: string;
      switch (mode) {
        case 'redact':
          replacement = `[${pii.label}_REDACTED]`;
          break;
        case 'mask':
          replacement = pii.mask(match);
          break;
        case 'fake':
        default:
          replacement = pii.fake(match);
          break;
      }
      replacements.set(match, replacement);
      return replacement;
    });
  }

  return { result, stats: { piiDetected: detected.length, categories } };
}

function anonymizeJsonValue(value: unknown, mode: 'mask' | 'fake' | 'redact'): unknown {
  if (typeof value === 'string') {
    return replacePii(value, mode).result;
  }
  if (Array.isArray(value)) {
    return value.map((v) => anonymizeJsonValue(v, mode));
  }
  if (value && typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      result[key] = anonymizeJsonValue(val, mode);
    }
    return result;
  }
  return value;
}

// ─── API Handlers ────────────────────────────────────────────────────────

export function handleAnonymize(body: AnonymizeRequest): AnonymizeResponse {
  const mode = body.mode || 'fake';
  if (!['mask', 'fake', 'redact'].includes(mode)) {
    throw new Error('mode must be one of: mask, fake, redact');
  }

  if (body.json) {
    const result = anonymizeJsonValue(body.json, mode);
    // Conta PII no JSON (serializa e detecta no texto)
    const serialized = JSON.stringify(body.json);
    const stats = detectPii(serialized);
    const categories = [...new Set(stats.map((s) => s.category))];
    const warnings: string[] = [];
    if (categories.length === 0) warnings.push('Nenhum PII detectado. Verifique se os dados contêm campos como CPF, e-mail ou telefone.');
    return { result, stats: { piiDetected: stats.length, categories, mode }, warnings };
  }

  if (body.text) {
    const { result, stats } = replacePii(body.text, mode);
    const warnings: string[] = [];
    if (stats.piiDetected === 0) warnings.push('Nenhum PII detectado. Verifique se o texto contém campos como CPF, e-mail ou telefone.');
    return { result, stats: { ...stats, mode }, warnings };
  }

  throw new Error('Provide either "text" or "json" field');
}

export function getDefaultProxyConfig(): ProxyConfig {
  return {
    enabled: false,
    regions: ['us-east-1', 'eu-west-1', 'sa-east-1'],
    currentRegion: 'sa-east-1',
    egressIp: '10.0.0.1',
    egressIpv6: '2001:db8::1',
    bandwidthUsed: 0,
    bandwidthLimit: 10737418240, // 10 GB
    activeConnections: 0,
    upstream: 'direct',
    provider: process.env.DURTMASK_PROXY_PROVIDER ?? 'none',
    providerHost: process.env.DURTMASK_PROXY_HOST ?? '',
    providerPort: Number(process.env.DURTMASK_PROXY_PORT ?? 0),
    providerUsername: process.env.DURTMASK_PROXY_USER ?? '',
    providerPassword: process.env.DURTMASK_PROXY_PASS ?? '',
    lastVerifiedEgressIp: '',
    lastVerifiedAt: null,
  };
}

/**
 * Testa a conectividade com o proxy real (BrightData / WireGuard / SOCKS5).
 * Faz uma requisição a um serviço de eco de IP através do proxy configurado
 * e retorna o IP de egresso real. Lança erro se o proxy não responder.
 *
 * Suporta:
 *   - provider "brightdata": HTTP proxy com auth básica (host:port, user/pass)
 *   - provider "wireguard": o egresso é a interface local, testa via proxy HTTP genérico
 *   - providerHost iniciando com http:// : endpoint de eco direto (útil para mocks locais)
 */
export async function testProxyConnection(config: ProxyConfig): Promise<{ egressIp: string; latencyMs: number; provider: string }> {
  if (!config.enabled) throw new Error('proxy is not enabled');
  if (!config.providerHost || !config.providerPort) throw new Error('proxy provider host/port not configured');

  const started = Date.now();
  const auth = config.providerUsername ? `Basic ${Buffer.from(`${config.providerUsername}:${config.providerPassword}`).toString('base64')}` : undefined;

  // Se providerHost for http://localhost:PORT, trata como endpoint de eco direto (mock local).
  const isDirectEcho = config.providerHost.startsWith('http://') || config.providerHost.startsWith('https://');
  if (isDirectEcho) {
    const echoUrl = `${config.providerHost.replace(/\/+$/, '')}/json`;
    const response = await fetch(echoUrl, {
      headers: { ...(auth ? { Authorization: auth } : {}) },
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) throw new Error(`mock proxy echo HTTP ${response.status}`);
    const data = (await response.json()) as { ip?: string };
    if (!data.ip) throw new Error('mock proxy echo returned no IP');
    return { egressIp: data.ip, latencyMs: Date.now() - started, provider: config.provider };
  }

  // Proxy real (BrightData): fetch via CONNECT usando a opção `proxy` do Bun.
  const proxyUrl = `http://${config.providerHost}:${config.providerPort}`;
  const response = await fetch('https://api.ipify.org?format=json', {
    headers: { ...(auth ? { Authorization: auth } : {}) },
    ...({ proxy: proxyUrl } as RequestInit),
    signal: AbortSignal.timeout(15_000),
  });

  if (!response.ok) throw new Error(`proxy test HTTP ${response.status}`);
  const data = (await response.json()) as { ip?: string };
  if (!data.ip) throw new Error('proxy test returned no IP');
  return { egressIp: data.ip, latencyMs: Date.now() - started, provider: config.provider };
}

// ─── Dados mock para leaks (substituído por feeds reais em produção) ─────
// Seeds só são populados quando DARKWEB_FEED_URL NÃO está configurado (dev/demo).
// Em produção com feed real, leaks vêm exclusivamente do poll do darkweb.

const MOCK_LEAKS: LeakEntry[] = [];
let mockSeeded = false;

/** Só popula dados demo quando não há feed configurado (evita vazamentos falsos para tenants novos). */
function ensureMockSeeds() {
  if (mockSeeded) return;
  mockSeeded = true;
  // Seeds só para demonstração — removidos em produção com feed real
  const FEED_URL = process.env.DARKWEB_FEED_URL ?? '';
  if (FEED_URL) return; // Em produção com feed, não injeta dados fictícios
  ingestLeak({ source: 'darkweb/pastebin', severity: 'high', title: 'Vazamento de credenciais — portal rh', description: 'Lista de e-mails e senhas do portal RH encontrada em paste público.', dataTypes: ['email', 'password'], status: 'new', matchedDomains: ['empresa-cliente.com.br'], matchedEmails: ['admin@empresa-cliente.com.br'] });
  ingestLeak({ source: 'telegram/leak-bot', severity: 'critical', title: 'Base de clientes — 50k registros', description: 'Base com CPF, nome, telefone e endereço de 50 mil clientes à venda em canal do Telegram.', dataTypes: ['cpf', 'name', 'phone', 'address'], status: 'new', matchedDomains: [], matchedEmails: ['sac@empresa-cliente.com.br'] });
  ingestLeak({ source: 'forum/exploit', severity: 'medium', title: 'Token de integração exposto', description: 'Token de integração com serviço de e-mail marketing exposto em fórum de segurança.', dataTypes: ['token', 'email'], status: 'investigating', matchedDomains: [], matchedEmails: ['integracao@empresa-cliente.com.br'] });
}

export function listLeaks(): LeakEntry[] {
  ensureMockSeeds();
  return MOCK_LEAKS;
}

export function ingestLeak(entry: Omit<LeakEntry, 'id' | 'firstSeenAt'> & { firstSeenAt?: string }): LeakEntry {
  const leak: LeakEntry = {
    id: crypto.randomUUID(),
    ...entry,
    firstSeenAt: entry.firstSeenAt ?? new Date().toISOString(),
  };
  MOCK_LEAKS.unshift(leak);
  // Mantém apenas os 1000 mais recentes
  if (MOCK_LEAKS.length > 1000) MOCK_LEAKS.length = 1000;
  return leak;
}

/** Reset do store mock de leaks - exportado EXCLUSIVAMENTE para suítes de teste (bun test compartilha
 * o módulo no mesmo processo entre arquivos *.test.ts; sem isso o ensureMockSeeds de um arquivo
 * "consumido" não repopula pro seguinte). Nunca chamar em código de aplicação. */
export function __resetMockLeaksForTests() {
  MOCK_LEAKS.length = 0;
  mockSeeded = false;
}