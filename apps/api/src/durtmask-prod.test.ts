import { beforeAll, describe, expect, it } from 'bun:test';

// bun test carrega o apps/api/.env.test (PRESIDIO_URL/DARKWEB_FEED_URL configurados). Estas suítes
// testam o comportamento SEM essas integrações. Como presidio.ts e darkweb.ts capturam o env em
// consts de módulo no import (config é lida uma vez no boot, por design), o import precisa ser
// DINÂMICO e acontecer DEPOIS de limpar o env - deletar process.env depois do import não tem efeito.
const savedEnv = {
  PRESIDIO_URL: process.env.PRESIDIO_URL,
  PRESIDIO_ANONYMIZER_URL: process.env.PRESIDIO_ANONYMIZER_URL,
  DARKWEB_FEED_URL: process.env.DARKWEB_FEED_URL,
};

type PresidioModule = typeof import('./presidio');
type DarkwebModule = typeof import('./darkweb');
type DurtmaskModule = typeof import('./durtmask');

let presidio: PresidioModule;
let darkweb: DarkwebModule;
let durtmask: DurtmaskModule;

beforeAll(async () => {
  delete process.env.PRESIDIO_URL;
  delete process.env.PRESIDIO_ANONYMIZER_URL;
  delete process.env.DARKWEB_FEED_URL;
  presidio = await import('./presidio');
  darkweb = await import('./darkweb');
  durtmask = await import('./durtmask');
  // Store mock de leaks é compartilhado entre os arquivos *.test.ts no mesmo processo do bun test.
  durtmask.__resetMockLeaksForTests();
});

describe('presidio integration', () => {
  it('is disabled when PRESIDIO_URL is not set (falls back to local engine)', () => {
    expect(presidio.isPresidioConfigured()).toBe(false);
  });

  it('falls back to local engine transparently', async () => {
    const result = await presidio.anonymizeWithPresidio({ text: 'Meu CPF é 529.982.247-25', mode: 'fake' });
    expect(result.stats.piiDetected).toBeGreaterThanOrEqual(1);
    expect(result.result as string).not.toContain('529.982.247-25');
  });
});

describe('dark web feed', () => {
  it('reports not configured when DARKWEB_FEED_URL is missing', () => {
    expect(darkweb.isDarkWebFeedConfigured()).toBe(false);
    const status = darkweb.darkWebStatus();
    expect(status.configured).toBe(false);
    expect(status.feedUrl).toBeNull();
    expect(status.entries).toBeGreaterThanOrEqual(3); // seeds
  });

  it('does not poll when not configured', async () => {
    const result = await darkweb.pollDarkWebFeed();
    expect(result.ingested).toBe(0);
    expect(result.skipped).toBe(0);
  });
});

describe('durtmask engine regression', () => {
  it('still anonymizes without presidio', () => {
    const result = durtmask.handleAnonymize({ json: { cpf: '529.982.247-25', email: 'maria@empresa.com.br' }, mode: 'mask' });
    const masked = result.result as { cpf: string; email: string };
    expect(masked.cpf).toContain('***');
    expect(masked.email).toContain('***');
  });

  it('leak ingest still works', () => {
    const before = durtmask.listLeaks().length;
    durtmask.ingestLeak({ source: 'unit-test', severity: 'low', title: 'Test leak', description: '', dataTypes: ['email'], status: 'new', matchedDomains: [], matchedEmails: [] });
    expect(durtmask.listLeaks().length).toBe(before + 1);
  });
});
