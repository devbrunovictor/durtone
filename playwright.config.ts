import { defineConfig, devices } from '@playwright/test';

// Execução seletiva por project:
//   npx playwright test --project=chromium   → só os testes de browser (roda o setup antes via dependencies)
//   npx playwright test --project=setup      → só a checagem de prontidão da API
//   npx playwright test                      → setup → chromium, nessa ordem
//
// Setup e ordem são orquestrados por `projects` + `dependencies` (não por hooks globais), e os
// servidores sobem via `webServer` array (API :3000 com .env.test, dashboard :3001 em dev).

const API_PORT = 3000;
const DASHBOARD_PORT = 3001;

export default defineConfig({
  testDir: './tests/e2e',
  fullyParallel: true,
  forbidOnly: !process.env.CI,
  retries: process.env.CI ? 2 : 0,
  reporter: process.env.CI ? [['github'], ['html', { open: 'never' }]] : [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: `http://localhost:${DASHBOARD_PORT}`,
    trace: 'retain-on-failure',
  },
  projects: [
    {
      name: 'setup',
      testMatch: /setup\.ts$/,
      use: { baseURL: `http://localhost:${API_PORT}` },
    },
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
      dependencies: ['setup'],
      testIgnore: /api\//,
    },
    {
      // Testes de API via request fixture (sem browser): control plane em :3000, auth local do .env.test.
      name: 'api',
      testMatch: /api\/.*\.spec\.ts$/,
      use: { baseURL: `http://localhost:${API_PORT}` },
      dependencies: ['setup'],
    },
  ],
  webServer: [
    {
      command: 'bun --env-file=apps/api/.env.test apps/api/src/index.ts',
      url: `http://localhost:${API_PORT}/health`,
      reuseExistingServer: true,
      timeout: 60_000,
    },
    {
      command: 'bun run --filter dashboard dev',
      url: `http://localhost:${DASHBOARD_PORT}`,
      reuseExistingServer: true,
      timeout: 120_000,
    },
  ],
});
