import { beforeAll, describe, expect, it, afterAll } from 'bun:test';
import { handleAnonymize, listLeaks, ingestLeak, __resetMockLeaksForTests } from './durtmask';

// bun test carrega o .env.test (DARKWEB_FEED_URL configurado → seeds mock ficam desligados por
// design: com feed real, leaks vêm só do poll). Esta suíte testa o caminho dev/demo COM seeds,
// então isolamos o env e o store mock antes de qualquer teste.
const savedFeedUrl = process.env.DARKWEB_FEED_URL;

beforeAll(() => {
  delete process.env.DARKWEB_FEED_URL;
  __resetMockLeaksForTests();
});

afterAll(() => {
  if (savedFeedUrl !== undefined) process.env.DARKWEB_FEED_URL = savedFeedUrl; else delete process.env.DARKWEB_FEED_URL;
});

describe('durtmask anonymization', () => {
  it('detects and replaces CPF and email in text (fake mode)', () => {
    const result = handleAnonymize({ text: 'Meu CPF é 529.982.247-25 e email maria@empresa.com.br', mode: 'fake' });
    expect(result.stats.piiDetected).toBe(2);
    expect(result.stats.categories).toContain('cpf');
    expect(result.stats.categories).toContain('email');
    expect(result.result as string).not.toContain('529.982.247-25');
    expect(result.result as string).not.toContain('maria@empresa.com.br');
  });

  it('masks values partially in mask mode', () => {
    const result = handleAnonymize({ json: { cpf: '529.982.247-25', email: 'maria@empresa.com.br' }, mode: 'mask' });
    const masked = result.result as { cpf: string; email: string };
    expect(masked.cpf).toContain('***');
    expect(masked.cpf).not.toContain('529.982.247-25');
    expect(masked.email).toContain('***');
  });

  it('redacts values completely in redact mode', () => {
    const result = handleAnonymize({ json: { nome: 'Maria Souza', cpf: '529.982.247-25' }, mode: 'redact' });
    const redacted = result.result as { nome: string; cpf: string };
    expect(redacted.nome).toContain('REDACTED');
    expect(redacted.cpf).toContain('REDACTED');
  });

  it('preserves structure for JSON input', () => {
    const result = handleAnonymize({ json: { user: { nome: 'Maria Souza', email: 'maria@empresa.com.br' }, active: true, count: 3 }, mode: 'fake' });
    const output = result.result as { user: { nome: string; email: string }; active: boolean; count: number };
    expect(output.active).toBe(true);
    expect(output.count).toBe(3);
    expect(output.user.nome).not.toBe('Maria Souza');
  });

  it('returns warning when no PII found', () => {
    const result = handleAnonymize({ text: 'hello world', mode: 'fake' });
    expect(result.stats.piiDetected).toBe(0);
    expect(result.warnings?.length).toBeGreaterThan(0);
  });

  it('rejects invalid mode', () => {
    expect(() => handleAnonymize({ text: 'teste', mode: 'invalid' as never })).toThrow();
  });

  it('requires text or json', () => {
    expect(() => handleAnonymize({ mode: 'fake' })).toThrow();
  });
});

describe('durtmask leaks', () => {
  it('lists seeded leaks', () => {
    const leaks = listLeaks();
    expect(leaks.length).toBeGreaterThanOrEqual(3);
    expect(leaks[0]).toHaveProperty('title');
    expect(leaks[0]).toHaveProperty('severity');
  });

  it('ingests a new leak at the top', () => {
    const before = listLeaks().length;
    const leak = ingestLeak({ source: 'test', severity: 'low', title: 'Leak de teste', description: '', dataTypes: ['email'], status: 'new', matchedDomains: [], matchedEmails: [] });
    const after = listLeaks();
    expect(after.length).toBe(before + 1);
    expect(after[0]!.id).toBe(leak.id);
    expect(after[0]!.firstSeenAt).toBeTruthy();
  });
});
