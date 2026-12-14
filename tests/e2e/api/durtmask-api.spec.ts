import { expect, test } from '@playwright/test';

// Project "api": exercita o control plane (DurtMask) via request fixture, sem browser.
// A API sobe com apps/api/.env.test (DURTONE_AUTH_REQUIRED=false → auth local liberada) e, com o
// docker compose de devs no ar, o sidecar Presidio também está (caminho híbrido de anonimização).
// Este spec substitui o script standalone apps/api/src/e2e-durtmask.ts (mantido como referência).

test('health responde ok', async ({ request }) => {
  const res = await request.get('/health');
  expect(res.ok()).toBeTruthy();
  expect(await res.json()).toMatchObject({ status: 'ok', service: 'durtone-api' });
});

test('anonymize (texto, fake mode) remove CPF/email do resultado', async ({ request }) => {
  const res = await request.post('/api/v1/durtmask/anonymize', {
    data: { text: 'Meu CPF é 529.982.247-25 e email maria@empresa.com.br', mode: 'fake' },
  });
  expect(res.ok()).toBeTruthy();
  const body = await res.json();
  expect(body.stats.piiDetected).toBeGreaterThanOrEqual(1);
  const serialized = JSON.stringify(body.result);
  expect(serialized).not.toContain('529.982.247-25');
  expect(serialized).not.toContain('maria@empresa.com.br');
});

test('anonymize (JSON, mask mode) preserva estrutura e remove os valores originais', async ({ request }) => {
  const res = await request.post('/api/v1/durtmask/anonymize', {
    data: { json: { cpf: '529.982.247-25', email: 'maria@empresa.com.br' }, mode: 'mask' },
  });
  expect(res.ok()).toBeTruthy();
  const body = await res.json();
  // Com Presidio ativo o caminho é híbrido (valores viram [DATA]/a***@exemplo.com); sem Presidio,
  // a engine local aplica *** - em ambos os casos o valor original não pode sobrar.
  expect(body.result).toHaveProperty('cpf');
  expect(body.result).toHaveProperty('email');
  const serialized = JSON.stringify(body.result);
  expect(serialized).not.toContain('529.982.247-25');
  expect(serialized).not.toContain('maria@empresa.com.br');
});

test('anonymize rejeita modo inválido com 400', async ({ request }) => {
  const res = await request.post('/api/v1/durtmask/anonymize', {
    data: { text: 'teste', mode: 'invalid' },
  });
  expect(res.status()).toBe(400);
});

test('leaks lista entradas com title/severity (shape { leaks, feed })', async ({ request }) => {
  const res = await request.get('/api/v1/durtmask/leaks');
  expect(res.ok()).toBeTruthy();
  const body = await res.json();
  expect(Array.isArray(body.leaks)).toBe(true);
  expect(body).toHaveProperty('feed');
  if (body.leaks.length > 0) {
    expect(body.leaks[0]).toHaveProperty('title');
    expect(body.leaks[0]).toHaveProperty('severity');
  }
});

test('feed/status reporta o feed mock configurado no .env.test', async ({ request }) => {
  const res = await request.get('/api/v1/durtmask/feed/status');
  expect(res.ok()).toBeTruthy();
  const status = await res.json();
  expect(status).toHaveProperty('configured');
  expect(status.configured).toBe(true); // DARKWEB_FEED_URL=http://localhost:3003/feed no .env.test
});
