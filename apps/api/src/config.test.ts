import { expect, test } from 'bun:test';
import { configSchema, DEFAULT_WAF_CONFIG } from './config';

// upstream não pode apontar para hosts locais (localhost/127.0.0.1/::1/0.0.0.0): o config.ts
// bloqueia a família inteira de loopback para prevenir self-proxy loop do DurtWall → API.
const VALID_UPSTREAM = 'http://app.cliente.com.br:3001';

test('configSchema validates and normalizes a WAF config payload', () => {
  const parsed = configSchema.parse({
    upstream: VALID_UPSTREAM,
    mode: 'block',
    alertWebhookUrl: 'https://hooks.example.com/alerts',
  });

  expect(parsed.upstream).toBe(VALID_UPSTREAM);
  expect(parsed.mode).toBe('block');
  expect(parsed.alertWebhookUrl).toBe('https://hooks.example.com/alerts');
});

test('configSchema rejects an invalid payload', () => {
  expect(() => configSchema.parse({ upstream: 'not-a-url', mode: 'block' })).toThrow();
  expect(() => configSchema.parse({ upstream: VALID_UPSTREAM, mode: 'bogus' })).toThrow();
});

test('configSchema rejects loopback upstreams (self-proxy loop)', () => {
  // localhost:3001 apontaria o DurtWall do cliente de volta para a própria API do DurtOne
  expect(() => configSchema.parse({ upstream: 'http://localhost:3001', mode: 'block' })).toThrow();
  expect(() => configSchema.parse({ upstream: 'http://127.0.0.1:3000', mode: 'block' })).toThrow();
});

test('DEFAULT_WAF_CONFIG is a fresh unconfigured state, not shared mutable state', () => {
  expect(DEFAULT_WAF_CONFIG).toEqual({
    upstream: '',
    mode: 'monitor',
    alertWebhookUrl: '',
    customRules: '',
    honeypotMode: 'dynamic',
    honeypotStaticTemplate: null,
    ipBlockTtlSeconds: 86400,
    probeWhitelist: '',
  });
});

test('configSchema accepts a probe whitelist', () => {
  const parsed = configSchema.parse({
    upstream: VALID_UPSTREAM,
    mode: 'block',
    probeWhitelist: '/admin/health\n/admin/status*',
  });
  expect(parsed.probeWhitelist).toBe('/admin/health\n/admin/status*');
});

test('configSchema accepts a static honeypot template and a custom IP-block TTL', () => {
  const parsed = configSchema.parse({
    upstream: VALID_UPSTREAM,
    mode: 'block',
    honeypotMode: 'static',
    honeypotStaticTemplate: { status: 200, body: '{"ok":true}' },
    ipBlockTtlSeconds: 3600,
  });
  expect(parsed.honeypotMode).toBe('static');
  expect(parsed.honeypotStaticTemplate).toEqual({ status: 200, body: '{"ok":true}' });
  expect(parsed.ipBlockTtlSeconds).toBe(3600);
});

test('configSchema allows an empty upstream so custom rules can be saved on their own', () => {
  const parsed = configSchema.parse({ upstream: '', mode: 'monitor', customRules: 'SecRule REQUEST_URI "@streq /x" "id:1,phase:1,deny"' });
  expect(parsed.upstream).toBe('');
});

test('configSchema accepts custom SecLang rules text', () => {
  const parsed = configSchema.parse({
    upstream: VALID_UPSTREAM,
    mode: 'block',
    customRules: 'SecRule REQUEST_URI "@streq /blocked" "id:900001,phase:1,deny,status:451"',
  });
  expect(parsed.customRules).toContain('id:900001');
});
