import { expect, test } from 'bun:test';
import { configSchema, DEFAULT_WAF_CONFIG } from './config';

test('configSchema validates and normalizes a WAF config payload', () => {
  const parsed = configSchema.parse({
    upstream: 'http://localhost:3001',
    mode: 'block',
    alertWebhookUrl: 'https://hooks.example.com/alerts',
  });

  expect(parsed.upstream).toBe('http://localhost:3001');
  expect(parsed.mode).toBe('block');
  expect(parsed.alertWebhookUrl).toBe('https://hooks.example.com/alerts');
});

test('configSchema rejects an invalid payload', () => {
  expect(() => configSchema.parse({ upstream: 'not-a-url', mode: 'block' })).toThrow();
  expect(() => configSchema.parse({ upstream: 'http://localhost:3001', mode: 'bogus' })).toThrow();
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
    upstream: 'http://localhost:3001',
    mode: 'block',
    probeWhitelist: '/admin/health\n/admin/status*',
  });
  expect(parsed.probeWhitelist).toBe('/admin/health\n/admin/status*');
});

test('configSchema accepts a static honeypot template and a custom IP-block TTL', () => {
  const parsed = configSchema.parse({
    upstream: 'http://localhost:3001',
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
    upstream: 'http://localhost:3001',
    mode: 'block',
    customRules: 'SecRule REQUEST_URI "@streq /blocked" "id:900001,phase:1,deny,status:451"',
  });
  expect(parsed.customRules).toContain('id:900001');
});
