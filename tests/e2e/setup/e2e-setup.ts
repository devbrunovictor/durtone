import { expect, test as setup } from '@playwright/test';

// Project "setup": garante que o control plane (API) está no ar antes que os projects de browser
// rodem (ver playwright.config.ts → projects[].dependencies). Sem hooks globais.
setup('control plane responde /health', async ({ request }) => {
  const res = await request.get('/health');
  expect(res.ok()).toBeTruthy();
  expect(await res.json()).toMatchObject({ status: 'ok', service: 'durtone-api' });
});
