import { expect, test } from '@playwright/test';

// Smoke headless do dashboard (Next.js em :3001, servido pelo webServer do playwright.config.ts).
// Páginas públicas (marketing/termos) - não dependem de Supabase Auth nem de interação humana.

test('home renderiza a landing pública', async ({ page }) => {
  await page.goto('/', { timeout: 120_000 });
  await expect(page).toHaveTitle(/DurtOne/i);
});

test('página de termos está acessível', async ({ page }) => {
  await page.goto('/termos', { timeout: 120_000 });
  await expect(page.locator('h1', { hasText: 'Termos de Uso' })).toBeVisible();
});
