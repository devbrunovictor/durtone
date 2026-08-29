import { expect, test } from 'bun:test';
import { correlateGuardianChange, correlateWafAttack } from './correlation';
import { resetEventBus, publishEvent, onEvent } from './eventBus';
import { buildExecutiveReport } from './report';
import { calculateSecurityScore } from './securityScore';

test('calculates the weighted unified security score', () => {
  const score = calculateSecurityScore({
    waf: { totalRequests: 100, blockedRequests: 80, errorRequests: 0, mode: 'block' },
    cspm: { postureScore: 70, totalChecks: 34 },
    itdr: { totalIdentities: 10, highRiskIdentities: 1, staleIdentities: 1 },
  });

  expect(score.components).toEqual({ waf: 100, cspm: 70, itdr: 80 });
  expect(score.score).toBe(85);
  expect(score.configured).toBe(true);
});

test('WAF efficacy is not just "% of traffic blocked" - a healthy deployment blocking little traffic still scores well, but monitor-only mode (never actually enforcing) scores lower than block mode', () => {
  const mostlyLegitTraffic = calculateSecurityScore({
    waf: { totalRequests: 1000, blockedRequests: 3, errorRequests: 0, mode: 'block' },
    cspm: { postureScore: 100, totalChecks: 1 },
    itdr: { totalIdentities: 0, highRiskIdentities: 0, staleIdentities: 0 },
  });
  expect(mostlyLegitTraffic.components.waf).toBe(100);

  const monitorOnly = calculateSecurityScore({
    waf: { totalRequests: 1000, blockedRequests: 3, errorRequests: 0, mode: 'monitor' },
    cspm: { postureScore: 100, totalChecks: 1 },
    itdr: { totalIdentities: 0, highRiskIdentities: 0, staleIdentities: 0 },
  });
  expect(monitorOnly.components.waf).toBe(50);

  const inspectionFailing = calculateSecurityScore({
    waf: { totalRequests: 100, blockedRequests: 3, errorRequests: 20, mode: 'block' },
    cspm: { postureScore: 100, totalChecks: 1 },
    itdr: { totalIdentities: 0, highRiskIdentities: 0, staleIdentities: 0 },
  });
  expect(inspectionFailing.components.waf).toBe(80);
});

test('reports configured:false when no pillar has any real data', () => {
  const score = calculateSecurityScore({
    waf: { totalRequests: 0, blockedRequests: 0, errorRequests: 0, mode: 'monitor' },
    cspm: { postureScore: 100, totalChecks: 0 },
    itdr: { totalIdentities: 0, highRiskIdentities: 0, staleIdentities: 0 },
  });

  expect(score.configured).toBe(false);
});

test('correlates blocked WAF traffic and Guardian changes to identities', () => {
  const identities = [{ id: 'svc-1', name: 'deploy', status: 'active' as const, permissions: ['iam:write'], ipAddresses: ['10.0.0.8'] }];
  expect(correlateWafAttack({ remoteIp: '10.0.0.8', blocked: true }, identities).action).toBe('revoke-active-matches');
  expect(correlateGuardianChange({ resource: 'role/admin', kind: 'changed', requiredPermission: 'iam:write' }, identities).action).toBe('audit-identity');
});

test('publishes locally and generates a readable PDF', async () => {
  resetEventBus();
  const received: string[] = [];
  onEvent('itdr.snapshot', (event) => { received.push(event.type); });
  await publishEvent({ type: 'itdr.snapshot', payload: { totalIdentities: 1 } });
  const pdf = await buildExecutiveReport(calculateSecurityScore({ waf: { totalRequests: 0, blockedRequests: 0, errorRequests: 0, mode: 'monitor' }, cspm: { postureScore: 100, totalChecks: 0 }, itdr: { totalIdentities: 0, highRiskIdentities: 0, staleIdentities: 0 } }));

  expect(received).toEqual(['itdr.snapshot']);
  expect(new TextDecoder().decode(pdf.slice(0, 5))).toBe('%PDF-');
});
