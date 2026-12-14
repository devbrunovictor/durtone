import { Elysia } from 'elysia';
import { createHash, randomBytes } from 'node:crypto';
import { decryptSecret, encryptSecret } from '@durtone/crypto';
import { buildIdentityProviderConfig, revokeIdentity, testConnection as testIdentityProviderConnection } from '@durtone/identity-providers';
import { testCloudAccountConnection } from '@durtone/cloud-providers';
import { getDiscoveryStats, ingestLogs, listEndpoints, listRequestLogs, replaceOpenApi, replaceOpenApiForTenant } from './discovery';
import { configSchema, DEFAULT_WAF_CONFIG } from './config';
import { getDefaultProxyConfig, handleAnonymize, ingestLeak, listLeaks, testProxyConnection } from './durtmask';
import { anonymizeWithPresidio, isPresidioConfigured } from './presidio';
import { darkWebStatus, isDarkWebFeedConfigured, pollDarkWebFeed } from './darkweb';
import { decodeHoneytokenTenantId, listHoneytokenCallbacks, recordHoneytokenCallback } from './honeytokens';
import { sendWebhookAlert } from './alerts';
import { checkoutRequestSchema, parseBillingWebhookEvent, PLAN_LABELS, planProductId, statusForBillingEvent } from './billing';
import { createSubscriptionCheckout } from '@durtone/payments';
import { getCspmSummary } from './cspm';
import { deleteCloudAccount, deleteDomain, deleteIdentityProvider, deleteInvitation, deleteTenantMembership, ensureUserProfile, findInvitationByToken, generateUniqueTenantSlug, getCloudAccountCredential, getDomain, getIdentityForRevoke, getIdentityProviderCredential, getPersistedConfig, getPersistedCspmSummary, getPersistedDiscoveryStats, getPersistedIdentityHygiene, getTenant, getTenantSubscription, insertCloudAccount, insertDomain, insertIdentityProvider, insertInvitation, insertMembership, insertTenant, listActiveRoutes, listBlockedIps, listCloudAccounts, listCorrelations, listDomains, listHoneypotHits, listIdentityProviders, listInvitations, listPersistedEndpoints, listPersistedIdentities, listPersistedLogs, listTenantMembers, listUserMemberships, listWorkerHeartbeats, markInvitationAccepted, persistConfig, persistEndpoints, persistLogs, persistScan, recordAuditLog, recordBlockedIp, recordHoneytokenEvent, recordObservedEndpoint, updateCloudAccount, updateCloudAccountHealth, updateConfigRulesStatus, updateIdentityProvider, updateIdentityProviderHealth, updateIdentityStatus, updateTenantCompanyData, updateTenantMembershipRole, updateTenantName, updateTenantSettings, upsertSubscription, upsertWorkerHeartbeat, type PersistedScan } from './storage';
import { correlateGuardianChange, correlateWafAttack, type CspmChange, type WafAttack } from './correlation';
import { onEvent, publishEvent } from './eventBus';
import { buildExecutiveReport } from './report';
import { calculateSecurityScore } from './securityScore';
import { getIdentityHygiene, listSecurityIdentities, replaceSecurityIdentities } from './securityState';
import { authenticateRequest, requireFleet, requireTenant } from './auth';
import { allowRequest } from './rateLimit';

const port = Number(process.env.PORT ?? 3000);
const HOSTNAME_PATTERN = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const USER_ROLES = ['owner', 'admin', 'member'] as const;
const CLOUD_PROVIDERS = ['aws', 'azure', 'gcp'] as const;
const IDENTITY_PROVIDER_KINDS = ['keycloak', 'okta', 'aws', 'google'] as const;
const REFRESH_INTERVAL_KEYS = ['stats', 'logs', 'endpoints', 'domains', 'cspm', 'itdr', 'security'] as const;
const DOCUMENT_TYPES = ['cnpj', 'cpf'] as const;
const COUNTRY_PATTERN = /^[A-Z]{2}$/;
const CNPJ_DIGITS = /^\d{14}$/;
const CPF_DIGITS = /^\d{11}$/;
const CURRENT_TERMS_VERSION = 'draft-1';

onEvent('waf.attack', async (event) => {
  if (!event.tenantId) return;
  const identities = (await listPersistedIdentities(event.tenantId)) ?? listSecurityIdentities(event.tenantId);
  const attack = event.payload as WafAttack;
  // Blocked-IP context: an IP that already fell into a honeypot is itself signal, even with no
  // identity match - the correlation UI can then show "IP já bloqueado (honeypot)" instead of a
  // bare "observe" that looks like nothing happened.
  const blocked = await listBlockedIps(event.tenantId);
  const blockedIpContext = blocked.find((entry) => entry.ip === attack.remoteIp)
    ? { isBlocked: true, reason: blocked.find((entry) => entry.ip === attack.remoteIp)?.reason ?? 'honeypot' }
    : { isBlocked: false, reason: null };
  const result = correlateWafAttack(attack, identities, blockedIpContext);
  await recordAuditLog({
    tenantId: event.tenantId,
    actorType: 'system',
    actorId: 'correlation-engine',
    action: 'correlation.detected',
    targetType: 'waf-attack',
    metadata: { source: 'durtwall', eventId: event.id, result },
  });
});
onEvent('cspm.drift', async (event) => {
  if (!event.tenantId) return;
  const identities = (await listPersistedIdentities(event.tenantId)) ?? listSecurityIdentities(event.tenantId);
  const result = correlateGuardianChange(event.payload as CspmChange, identities);
  await recordAuditLog({
    tenantId: event.tenantId,
    actorType: 'system',
    actorId: 'correlation-engine',
    action: 'correlation.detected',
    targetType: 'cspm-drift',
    metadata: { source: 'durtguardian', eventId: event.id, result },
  });
});

// ─── DurtMask — Dark Web polling worker ───────────────────────────────────
// Polls the dark web feed periodically (like DurtGuardian/DurtScope workers)
// and records heartbeat status so the dashboard can show DurtMask as "active".
const DURTMASK_POLL_MS = Number(process.env.DARKWEB_POLL_MS ?? 15 * 60 * 1000);
let durtmaskPollInFlight = false;

async function pollDurtMaskFeed() {
  if (durtmaskPollInFlight) return;
  if (!isDarkWebFeedConfigured()) {
    // Sem feed configurado — worker dorme, sem erro.
    await upsertWorkerHeartbeat('durtmask', {
      status: 'healthy',
      detail: { mode: 'demo', feedConfigured: false, message: 'DARKWEB_FEED_URL não configurado — usando dados de demonstração' },
    }).catch(() => {});
    return;
  }
  durtmaskPollInFlight = true;
  try {
    const result = await pollDarkWebFeed();
    console.log(JSON.stringify({
      status: 'poll-complete',
      service: 'durtmask',
      ingested: result.ingested,
      skipped: result.skipped,
      entries: darkWebStatus().entries,
    }));
    await upsertWorkerHeartbeat('durtmask', {
      status: 'healthy',
      detail: { feedConfigured: true, ingested: result.ingested, skipped: result.skipped, entries: darkWebStatus().entries },
    }).catch(() => {});
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(JSON.stringify({ status: 'poll-failed', service: 'durtmask', error: message }));
    await upsertWorkerHeartbeat('durtmask', {
      status: 'unhealthy',
      detail: { feedConfigured: true },
      lastError: message,
    }).catch(() => {});
  } finally {
    durtmaskPollInFlight = false;
  }
}

console.log(`DurtMask worker started - dark web monitoring, checking every ${DURTMASK_POLL_MS}ms`);
void pollDurtMaskFeed();
setInterval(() => {
  void pollDurtMaskFeed();
}, DURTMASK_POLL_MS);

const app = new Elysia()
  .onRequest(({ request, set }) => {
    set.headers['Access-Control-Allow-Origin'] = process.env.DASHBOARD_ORIGIN ?? 'http://localhost:3001';
    set.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, X-Tenant-ID';
    set.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS';
    if (request.method === 'OPTIONS') {
      set.status = 204;
      return '';
    }
  })
  .onBeforeHandle(async ({ request, path }) => {
    if (!path.startsWith('/api/v1/')) return;
    // Public: lets someone check an invitation (tenant name/role/expiry) before they even have an account.
    if (request.method === 'GET' && /^\/api\/v1\/invitations\/[^/]+$/.test(path)) return;
    const result = await authenticateRequest(request);
    if (result.ok) return;
    return new Response(JSON.stringify({ error: result.error }), {
      status: result.status,
      headers: { 'Content-Type': 'application/json' },
    });
  })
  .onBeforeHandle(async ({ request, path, set }) => {
    if (!path.startsWith('/api/v1/')) return;
    try {
      const identity = request.headers.get('authorization') ?? request.headers.get('x-forwarded-for') ?? 'anonymous';
      const key = Bun.hash(`${identity}:${path}`).toString();
      if (await allowRequest(key)) return;
      set.status = 429;
      return { error: 'rate limit exceeded' };
    } catch {
      set.status = 503;
      return { error: 'rate limiting unavailable' };
    }
  })
  .get('/health', () => ({ status: 'ok', service: 'durtone-api' }))
  .get('/', () => ({ name: 'DurtOne Control Plane', status: 'running' }))
  .post('/api/v1/ingest/logs', async ({ body, request, set }) => {
    try {
      const fleet = await requireFleet(request);
      if (fleet.ok) {
        // The edge fleet serves many tenants in one process - each entry carries its own tenantId
        // instead of it being derived from a single-tenant bearer token.
        const entries = Array.isArray(body) ? body : (body as { logs?: unknown[] }).logs ?? [];
        const fleetEntries = entries as Array<{ tenantId?: string; method: string; path: string; status: number; blocked?: boolean; reason?: string; remoteIp?: string; remote_ip?: string; response_shape?: Record<string, string>; response_content_type?: string; security_headers?: { present: string[]; missing: string[] } }>;
        let accepted = 0;
        for (const entry of fleetEntries) {
          if (typeof entry.tenantId !== 'string' || !entry.tenantId) continue;
          const remoteIp = entry.remoteIp ?? entry.remote_ip;
          const blocked = entry.blocked ?? entry.status === 403;
          const reason = entry.reason ?? (entry.status === 403 ? 'waf' : '');
          await persistLogs(entry.tenantId, [{ method: entry.method, path: entry.path, status: entry.status, blocked, reason, remoteIp }]);
          await recordObservedEndpoint(entry.tenantId, entry.method.toUpperCase(), entry.path, entry.status, entry.response_shape, entry.response_content_type, entry.security_headers);
          if (blocked && remoteIp) void publishEvent({ type: 'waf.attack', tenantId: entry.tenantId, payload: { remoteIp, blocked: true, path: entry.path, reason } });
          accepted += 1;
        }
        return { accepted };
      }

      const tenant = await requireTenant(request);
      if (!tenant.ok) {
        set.status = tenant.status;
        return { error: tenant.error };
      }
      const count = ingestLogs(body);
      const entries = Array.isArray(body) ? body : (body as { logs?: unknown[] }).logs ?? [];
      const persistedEntries = (entries as Array<{ method: string; path: string; status: number; blocked?: boolean; reason?: string; remoteIp?: string; remote_ip?: string }>).map((entry) => ({
        method: entry.method,
        path: entry.path,
        status: entry.status,
        blocked: entry.blocked ?? entry.status === 403,
        reason: entry.reason ?? (entry.status === 403 ? 'waf' : ''),
        remoteIp: entry.remoteIp ?? entry.remote_ip,
      }));
      await persistLogs(tenant.tenantId, persistedEntries);
      await persistEndpoints(tenant.tenantId, listEndpoints());
      for (const entry of entries as Array<{ remoteIp?: string; remote_ip?: string; blocked?: boolean; path?: string; reason?: string }>) {
        const remoteIp = entry.remoteIp ?? entry.remote_ip;
        if (entry.blocked && remoteIp) void publishEvent({ type: 'waf.attack', tenantId: tenant.tenantId, payload: { remoteIp, blocked: true, path: entry.path, reason: entry.reason } });
      }
      return { accepted: count };
    } catch {
      set.status = 400;
      return { error: 'invalid log payload' };
    }
  })
  .get('/api/v1/edge/routing-table', async ({ request, set }) => {
    const fleet = await requireFleet(request);
    if (!fleet.ok) {
      set.status = fleet.status;
      return { error: fleet.error };
    }
    return { routes: await listActiveRoutes() };
  })
  .post('/api/v1/edge/heartbeat', async ({ body, request, set }) => {
    const fleet = await requireFleet(request);
    if (!fleet.ok) {
      set.status = fleet.status;
      return { error: fleet.error };
    }
    const input = body as { routesApplied?: unknown; honeypotMode?: unknown; honeypotHealthy?: unknown; ruleErrors?: unknown; blockedIps?: unknown };
    const honeypotHealthy = input.honeypotHealthy !== false;
    await upsertWorkerHeartbeat('durtwall', {
      status: honeypotHealthy ? 'healthy' : 'unhealthy',
      detail: {
        routesApplied: typeof input.routesApplied === 'number' ? input.routesApplied : 0,
        honeypotMode: typeof input.honeypotMode === 'string' ? input.honeypotMode : 'unknown',
        honeypotHealthy,
      },
    });
    // Per-tenant custom-WAF-rule compile status for this poll (empty string = compiled fine) -
    // see apps/durtwall's routing.go/wafCache. Only tenants with non-empty customRules are ever
    // included, so this never touches tenants who haven't written any.
    if (input.ruleErrors && typeof input.ruleErrors === 'object') {
      for (const [tenantId, error] of Object.entries(input.ruleErrors as Record<string, unknown>)) {
        await updateConfigRulesStatus(tenantId, typeof error === 'string' && error ? error : null);
      }
    }
    // IPs a DurtWall instance saw hit a honeypot (isOWASPProbe()/deception.go) since its last
    // heartbeat, keyed by tenant. TTL comes from that tenant's own configs.ip_block_ttl_seconds
    // (read server-side in recordBlockedIp), not trusted from the edge. Every other fleet
    // instance picks the block up on its next routing-table poll (~15s), so a fast multi-instance
    // scan can land a handful of extra hits elsewhere before the block is fleet-wide - accepted
    // tradeoff, same cadence the rest of the fleet already runs on.
    if (input.blockedIps && typeof input.blockedIps === 'object') {
      for (const [tenantId, ips] of Object.entries(input.blockedIps as Record<string, unknown>)) {
        if (!Array.isArray(ips)) continue;
        for (const ip of ips) {
          if (typeof ip !== 'string' || !ip) continue;
          const isFirst = await recordBlockedIp(tenantId, ip);
          // Alert on the honeypot itself, not just later honeytoken misuse: a tenant should know
          // an attacker is on their perimeter right when they're first caught, whether or not that
          // attacker ever acts on a stolen honeytoken. Scoped to first-seen-ever per (tenant, ip) -
          // no re-alert flood from the same IP getting re-flagged after its block simply expires.
          if (isFirst) {
            const config = await getPersistedConfig(tenantId);
            if (config?.alertWebhookUrl) {
              void sendWebhookAlert(config.alertWebhookUrl, `DurtOne: um IP (${ip}) caiu no honeypot do DurtWall e foi marcado como malicioso - isso costuma indicar uma varredura ou tentativa de exploração ativa contra o seu perímetro.`);
            }
            await recordAuditLog({
              tenantId,
              actorType: 'system',
              actorId: 'honeypot-detection',
              action: 'honeypot.triggered',
              metadata: { ip },
            });
          }
        }
      }
    }
    return { ok: true };
  })
  .get('/api/v1/blocked-ips', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return { blockedIps: await listBlockedIps(tenant.tenantId) };
  })
  .post('/api/v1/openapi', async ({ body, request, set }) => {
    try {
      const tenant = await requireTenant(request);
      if (!tenant.ok) {
        set.status = tenant.status;
        return { error: tenant.error };
      }
      // Per-tenant OpenAPI: the discovered-endpoint classification (documented vs shadow) in
      // DurtShield's surface depends on THIS tenant's own OpenAPI contract, not a global one.
      const routes = replaceOpenApiForTenant(tenant.tenantId, body);
      return { routes };
    } catch {
      set.status = 400;
      return { error: 'invalid OpenAPI document' };
    }
  })
  .get('/api/v1/honeypot/activity', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const config = await getPersistedConfig(tenant.tenantId);
    const hits = await listHoneypotHits(tenant.tenantId);
    const blockedIps = await listBlockedIps(tenant.tenantId);
    return {
      activity: hits,
      blockedIps,
      honeypotMode: config?.honeypotMode ?? 'dynamic',
      ipBlockTtlSeconds: config?.ipBlockTtlSeconds ?? 86400,
    };
  })
  .get('/api/v1/endpoints', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return { endpoints: (await listPersistedEndpoints(tenant.tenantId)) ?? listEndpoints() };
  })
  .get('/api/v1/logs', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return { logs: (await listPersistedLogs(tenant.tenantId)) ?? listRequestLogs() };
  })
  .get('/api/v1/stats', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return (await getPersistedDiscoveryStats(tenant.tenantId)) ?? getDiscoveryStats();
  })
  .get('/api/v1/cspm/summary', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return (await getPersistedCspmSummary(tenant.tenantId)) ?? getCspmSummary();
  })
  .post('/api/v1/domains', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const hostname = typeof (body as { hostname?: unknown })?.hostname === 'string' ? (body as { hostname: string }).hostname.trim().toLowerCase() : '';
    if (!HOSTNAME_PATTERN.test(hostname)) {
      set.status = 400;
      return { error: 'invalid hostname' };
    }
    let domain;
    try {
      domain = await insertDomain(tenant.tenantId, hostname);
    } catch {
      set.status = 409;
      return { error: 'hostname already registered' };
    }
    if (!domain) {
      set.status = 503;
      return { error: 'domain storage is unavailable' };
    }
    // Certificados TLS não são mais emitidos pela API do Fly (deploy migrado para OCI/Docker).
    // O domínio nasce no status default do banco (pending_dns) e o provisionamento de certificado
    // fica a cargo da camada de borda onde o DurtWall estiver publicado.
    return (await getDomain(tenant.tenantId, domain.id)) ?? domain;
  })
  .get('/api/v1/domains', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return { domains: (await listDomains(tenant.tenantId)) ?? [] };
  })
  .delete('/api/v1/domains/:id', async ({ params, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const domain = await getDomain(tenant.tenantId, params.id);
    if (!domain) {
      set.status = 404;
      return { error: 'domain not found' };
    }
    const deleted = await deleteDomain(tenant.tenantId, params.id);
    return { deleted };
  })
  .post('/api/v1/cspm/scans', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const scan = body as PersistedScan;
    if (!scan.provider || !Array.isArray(scan.findings)) {
      set.status = 400;
      return { error: 'invalid CSPM scan' };
    }
    await persistScan(tenant.tenantId, scan);
    for (const drift of scan.drifts ?? []) void publishEvent({ type: 'cspm.drift', tenantId: tenant.tenantId, payload: drift });
    return { accepted: true };
  })
  .post('/api/v1/itdr/identities', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    try {
      const identities = replaceSecurityIdentities(tenant.tenantId, body);
      void publishEvent({ type: 'itdr.snapshot', tenantId: tenant.tenantId, payload: { totalIdentities: identities.length } });
      return { accepted: identities.length };
    } catch {
      set.status = 400;
      return { error: 'invalid identity snapshot' };
    }
  })
  .get('/api/v1/itdr/identities', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const persisted = await listPersistedIdentities(tenant.tenantId);
    return { identities: persisted ?? listSecurityIdentities(tenant.tenantId) };
  })
  .post('/api/v1/identities/:id/revoke', async ({ params, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const identity = await getIdentityForRevoke(tenant.tenantId, params.id);
    if (!identity) {
      set.status = 404;
      return { error: 'identity not found' };
    }
    try {
      const decrypted = decryptSecret(identity.credentialRef);
      const config = buildIdentityProviderConfig(identity, decrypted);
      const result = await revokeIdentity(config, { id: identity.externalId, name: identity.name });
      await updateIdentityStatus(identity.id, 'suspended');
      await recordAuditLog({
        tenantId: tenant.tenantId,
        actorType: 'user',
        actorId: tenant.userId,
        action: 'identity.revoke',
        targetType: 'identity',
        targetId: identity.id,
        metadata: { provider: result.provider, actionTaken: result.action, identityName: identity.name },
      });
      return { revoked: true, provider: result.provider, action: result.action };
    } catch (error) {
      set.status = 502;
      return { error: error instanceof Error ? error.message : 'revoke failed' };
    }
  })
  .get('/api/v1/security/score', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return calculateSecurityScore({
      waf: (await getPersistedDiscoveryStats(tenant.tenantId)) ?? getDiscoveryStats(),
      cspm: (await getPersistedCspmSummary(tenant.tenantId)) ?? getCspmSummary(),
      itdr: (await getPersistedIdentityHygiene(tenant.tenantId)) ?? getIdentityHygiene(tenant.tenantId),
    });
  })
  .get('/api/v1/security/correlations', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return { correlations: (await listCorrelations(tenant.tenantId)) ?? [] };
  })
  .get('/api/v1/security/report.pdf', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const pdf = await buildExecutiveReport(calculateSecurityScore({
      waf: (await getPersistedDiscoveryStats(tenant.tenantId)) ?? getDiscoveryStats(),
      cspm: (await getPersistedCspmSummary(tenant.tenantId)) ?? getCspmSummary(),
      itdr: (await getPersistedIdentityHygiene(tenant.tenantId)) ?? getIdentityHygiene(tenant.tenantId),
    }));
    set.headers['Content-Type'] = 'application/pdf';
    set.headers['Content-Disposition'] = 'attachment; filename="durtone-security-report.pdf"';
    return new Response(pdf);
  })
  .get('/api/v1/config', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const persisted = await getPersistedConfig(tenant.tenantId);
    if (!persisted) return DEFAULT_WAF_CONFIG;
    return {
      upstream: persisted.upstream,
      mode: persisted.mode as 'block' | 'monitor',
      alertWebhookUrl: persisted.alertWebhookUrl ?? '',
      customRules: persisted.customRules ?? '',
      customRulesError: persisted.customRulesError ?? null,
      honeypotMode: persisted.honeypotMode ?? 'dynamic',
      honeypotStaticTemplate: persisted.honeypotStaticTemplate ?? null,
      ipBlockTtlSeconds: persisted.ipBlockTtlSeconds ?? 86400,
      probeWhitelist: persisted.probeWhitelist ?? '',
      ...(persisted.settings ?? {}),
    };
  })
  .put('/api/v1/config', async ({ body, request, set }) => {
    try {
      const tenant = await requireTenant(request);
      if (!tenant.ok) {
        set.status = tenant.status;
        return { error: tenant.error };
      }
      const response = configSchema.parse(body);
      await persistConfig(tenant.tenantId, {
        upstream: response.upstream,
        mode: response.mode,
        alertWebhookUrl: response.alertWebhookUrl,
        customRules: response.customRules,
        honeypotMode: response.honeypotMode,
        honeypotStaticTemplate: response.honeypotStaticTemplate,
        ipBlockTtlSeconds: response.ipBlockTtlSeconds,
        probeWhitelist: response.probeWhitelist,
      });
      return response;
    } catch {
      set.status = 400;
      return { error: 'invalid WAF configuration' };
    }
  })
  .get('/api/v1/billing/plans', () => ({ plans: Object.entries(PLAN_LABELS).map(([id, label]) => ({ id, label, available: Boolean(planProductId(id)) })) }))
  .get('/api/v1/billing/subscription', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const subscription = await getTenantSubscription(tenant.tenantId);
    return subscription ?? { plan: null, status: 'none', provider: null, providerSubscriptionId: null, currentPeriodEnd: null };
  })
  .post('/api/v1/billing/checkout', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const apiKey = process.env.ABACATEPAY_API_KEY;
    if (!apiKey) {
      set.status = 503;
      return { error: 'billing_not_configured' };
    }
    try {
      const { plan } = checkoutRequestSchema.parse(body);
      const productId = planProductId(plan);
      if (!productId) {
        set.status = 400;
        return { error: `plan "${plan}" has no AbacatePay product configured` };
      }
      const checkout = await createSubscriptionCheckout(apiKey, {
        productId,
        externalId: tenant.tenantId,
        completionUrl: process.env.ABACATEPAY_COMPLETION_URL,
      });
      await upsertSubscription(tenant.tenantId, { plan, status: 'pending', provider: 'abacatepay', providerSubscriptionId: checkout.id });
      return { url: checkout.url };
    } catch (error) {
      set.status = 502;
      return { error: error instanceof Error ? error.message : 'checkout creation failed' };
    }
  })
  .post('/api/v1/billing/webhook', async ({ body, query, set }) => {
    // AbacatePay's docs don't document a signature header for webhooks - a secret we chose
    // ourselves and embedded in the registered endpoint URL (see packages/payments'
    // registerWebhook) is the one verification mechanism guaranteed to work regardless of what
    // (if anything) they echo back.
    const expectedSecret = process.env.ABACATEPAY_WEBHOOK_SECRET;
    if (!expectedSecret || query.secret !== expectedSecret) {
      set.status = 401;
      return { error: 'invalid webhook secret' };
    }
    const parsed = parseBillingWebhookEvent(body);
    if (!parsed) {
      set.status = 400;
      return { error: 'unrecognized webhook payload' };
    }
    await upsertSubscription(parsed.tenantId, {
      plan: (await getTenantSubscription(parsed.tenantId))?.plan ?? 'starter',
      status: statusForBillingEvent(parsed.event),
      provider: 'abacatepay',
      providerSubscriptionId: parsed.subscriptionId,
    });
    await recordAuditLog({
      tenantId: parsed.tenantId,
      actorType: 'system',
      actorId: 'abacatepay-webhook',
      action: 'billing.event',
      metadata: { event: parsed.event, status: parsed.status },
    });
    return { ok: true };
  })
  .get('/api/v1/tenants', async ({ request, set }) => {
    const result = await authenticateRequest(request);
    if (!result.ok) {
      set.status = result.status;
      return { error: result.error };
    }
    const userId = result.context?.userId;
    if (!userId || userId === 'fleet') {
      const fallbackId = process.env.DURTONE_TENANT_ID ?? '00000000-0000-0000-0000-000000000001';
      const fallbackTenant = await getTenant(fallbackId);
      return { memberships: fallbackTenant ? [{ tenantId: fallbackTenant.id, name: fallbackTenant.name, slug: fallbackTenant.slug, role: 'owner', country: fallbackTenant.country }] : [] };
    }
    return { memberships: (await listUserMemberships(userId)) ?? [] };
  })
  .post('/api/v1/tenants', async ({ body, request, set }) => {
    const result = await authenticateRequest(request);
    if (!result.ok) {
      set.status = result.status;
      return { error: result.error };
    }
    const userId = result.context?.userId;
    const email = result.context?.email;
    if (!userId || userId === 'fleet' || !email) {
      set.status = 503;
      return { error: 'tenant creation requires Supabase authentication' };
    }
    const input = body as { name?: unknown; country?: unknown; documentType?: unknown; documentNumber?: unknown; legalName?: unknown; termsAccepted?: unknown };
    const name = typeof input.name === 'string' ? input.name.trim() : '';
    if (!name || name.length > 160) {
      set.status = 400;
      return { error: 'tenant name is required' };
    }
    const country = typeof input.country === 'string' ? input.country.toUpperCase() : 'BR';
    if (!COUNTRY_PATTERN.test(country)) {
      set.status = 400;
      return { error: 'invalid country' };
    }
    if (input.termsAccepted !== true) {
      set.status = 400;
      return { error: 'terms_not_accepted' };
    }
    let documentType: string | undefined;
    let documentNumber: string | undefined;
    const legalName = typeof input.legalName === 'string' ? input.legalName.trim() : '';
    if (country === 'BR') {
      documentType = typeof input.documentType === 'string' ? input.documentType : '';
      documentNumber = typeof input.documentNumber === 'string' ? input.documentNumber.replace(/\D/g, '') : '';
      if (!DOCUMENT_TYPES.includes(documentType as typeof DOCUMENT_TYPES[number])) {
        set.status = 400;
        return { error: 'invalid document type' };
      }
      const digitsOk = documentType === 'cnpj' ? CNPJ_DIGITS.test(documentNumber) : CPF_DIGITS.test(documentNumber);
      if (!digitsOk || !legalName) {
        set.status = 400;
        return { error: 'invalid document number or legal name' };
      }
    }
    const slug = await generateUniqueTenantSlug(name);
    const tenant = await insertTenant(name, slug, {
      country,
      documentType,
      documentNumber,
      legalName: legalName || undefined,
      termsVersion: CURRENT_TERMS_VERSION,
    });
    if (!tenant) {
      set.status = 503;
      return { error: 'tenant storage is unavailable' };
    }
    await ensureUserProfile(userId, email);
    await insertMembership(userId, tenant.id, 'owner');
    await recordAuditLog({ tenantId: tenant.id, actorType: 'user', actorId: userId, action: 'tenant.created' });
    return tenant;
  })
  .get('/api/v1/invitations/:token', async ({ params, set }) => {
    const tokenHash = createHash('sha256').update(params.token).digest('hex');
    const invitation = await findInvitationByToken(tokenHash);
    if (!invitation) {
      set.status = 404;
      return { error: 'invitation not found' };
    }
    return {
      tenantName: invitation.tenantName,
      email: invitation.email,
      role: invitation.role,
      expired: new Date(invitation.expiresAt).getTime() < Date.now(),
      accepted: Boolean(invitation.acceptedAt),
    };
  })
  .post('/api/v1/invitations/:token/accept', async ({ params, request, set }) => {
    const result = await authenticateRequest(request);
    if (!result.ok) {
      set.status = result.status;
      return { error: result.error };
    }
    const userId = result.context?.userId;
    const email = result.context?.email;
    if (!userId || userId === 'fleet' || !email) {
      set.status = 503;
      return { error: 'accepting an invitation requires Supabase authentication' };
    }
    const tokenHash = createHash('sha256').update(params.token).digest('hex');
    const invitation = await findInvitationByToken(tokenHash);
    if (!invitation) {
      set.status = 404;
      return { error: 'invitation not found' };
    }
    if (invitation.acceptedAt) {
      set.status = 410;
      return { error: 'invitation already accepted' };
    }
    if (new Date(invitation.expiresAt).getTime() < Date.now()) {
      set.status = 410;
      return { error: 'invitation expired' };
    }
    if (email.toLowerCase() !== invitation.email.toLowerCase()) {
      set.status = 403;
      return { error: 'this invitation was sent to a different e-mail address' };
    }
    await ensureUserProfile(userId, email);
    await insertMembership(userId, invitation.tenantId, invitation.role);
    await markInvitationAccepted(invitation.id);
    await recordAuditLog({ tenantId: invitation.tenantId, actorType: 'user', actorId: userId, action: 'invitation.accepted', targetType: 'invitation', targetId: invitation.id });
    return { tenantId: invitation.tenantId, role: invitation.role };
  })
  .get('/api/v1/tenant', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const record = await getTenant(tenant.tenantId);
    if (!record) {
      set.status = 404;
      return { error: 'tenant not found' };
    }
    // documentNumber (CNPJ/CPF) is sensitive (LGPD) - never returned to the caller.
    const { documentNumber: _, ...safe } = record;
    return safe;
  })
  .put('/api/v1/tenant', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const name = typeof (body as { name?: unknown })?.name === 'string' ? (body as { name: string }).name.trim() : '';
    if (!name || name.length > 160) {
      set.status = 400;
      return { error: 'tenant name is required' };
    }
    let record = await updateTenantName(tenant.tenantId, name);
    if (!record) {
      set.status = 503;
      return { error: 'tenant storage is unavailable' };
    }
    const refreshIntervalsInput = (body as { refreshIntervals?: unknown }).refreshIntervals;
    if (refreshIntervalsInput && typeof refreshIntervalsInput === 'object') {
      const sanitized: Record<string, number> = {};
      for (const key of REFRESH_INTERVAL_KEYS) {
        const value = (refreshIntervalsInput as Record<string, unknown>)[key];
        if (typeof value === 'number' && Number.isFinite(value)) {
          sanitized[key] = Math.min(300_000, Math.max(5_000, Math.round(value)));
        }
      }
      const updated = await updateTenantSettings(tenant.tenantId, { ...record.settings, refreshIntervals: sanitized });
      if (updated) record = updated;
    }
    // Company data (non-sensitive): legalName, country, documentType - documentNumber is
    // sensitive (CNPJ/CPF) and is NEVER returned or accepted by this endpoint.
    const legalName = (body as { legalName?: unknown }).legalName;
    const country = (body as { country?: unknown }).country;
    const documentType = (body as { documentType?: unknown }).documentType;
    if (legalName !== undefined || country !== undefined || documentType !== undefined) {
      const updated = await updateTenantCompanyData(tenant.tenantId, {
        legalName: typeof legalName === 'string' ? legalName.trim() : undefined,
        country: typeof country === 'string' && country.length === 2 ? country.toUpperCase() : undefined,
        documentType: typeof documentType === 'string' && ['cnpj', 'cpf'].includes(documentType.toLowerCase()) ? documentType.toLowerCase() : undefined,
      });
      if (updated) record = updated;
    }
    // Strip sensitive fields before returning to the caller
    const { documentNumber: _, ...safe } = record;
    return safe;
  })
  .put('/api/v1/tenant/notifications', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const record = await getTenant(tenant.tenantId);
    if (!record) {
      set.status = 404;
      return { error: 'tenant not found' };
    }
    // surfaceBadgeEnabled: whether the dashboard nav shows the Shadow-API counter badge -
    // off by default, tenant can enable it from the DurtShield surface page.
    const surfaceBadgeEnabled = (body as { surfaceBadgeEnabled?: unknown }).surfaceBadgeEnabled === true;
    const updated = await updateTenantSettings(tenant.tenantId, { ...record.settings, surfaceBadgeEnabled });
    if (!updated) {
      set.status = 503;
      return { error: 'tenant storage is unavailable' };
    }
    return updated;
  })
  .get('/api/v1/tenant/users', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return { users: (await listTenantMembers(tenant.tenantId)) ?? [] };
  })
  .put('/api/v1/tenant/users/:id', async ({ params, body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const role = typeof (body as { role?: unknown })?.role === 'string' ? (body as { role: string }).role : '';
    if (!USER_ROLES.includes(role as typeof USER_ROLES[number])) {
      set.status = 400;
      return { error: 'invalid role' };
    }
    const result = await updateTenantMembershipRole(tenant.tenantId, params.id, role);
    if (result === 'not_found') {
      set.status = 404;
      return { error: 'member not found' };
    }
    if (result === 'last_owner') {
      set.status = 400;
      return { error: 'a tenant must keep at least one owner' };
    }
    return { updated: true };
  })
  .delete('/api/v1/tenant/users/:id', async ({ params, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const result = await deleteTenantMembership(tenant.tenantId, params.id);
    if (result === 'not_found') {
      set.status = 404;
      return { error: 'member not found' };
    }
    if (result === 'last_owner') {
      set.status = 400;
      return { error: 'a tenant must keep at least one owner' };
    }
    return { deleted: true };
  })
  .get('/api/v1/tenant/invitations', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return { invitations: (await listInvitations(tenant.tenantId)) ?? [] };
  })
  .post('/api/v1/tenant/invitations', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const email = typeof (body as { email?: unknown })?.email === 'string' ? (body as { email: string }).email.trim().toLowerCase() : '';
    const role = typeof (body as { role?: unknown })?.role === 'string' ? (body as { role: string }).role : 'member';
    if (!EMAIL_PATTERN.test(email)) {
      set.status = 400;
      return { error: 'invalid email' };
    }
    if (!USER_ROLES.includes(role as typeof USER_ROLES[number])) {
      set.status = 400;
      return { error: 'invalid role' };
    }
    const token = randomBytes(32).toString('hex');
    const tokenHash = createHash('sha256').update(token).digest('hex');
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    const invitedBy = UUID_PATTERN.test(tenant.userId) ? tenant.userId : undefined;
    const invitation = await insertInvitation(tenant.tenantId, email, role, tokenHash, expiresAt, invitedBy);
    if (!invitation) {
      set.status = 503;
      return { error: 'invitation storage is unavailable' };
    }
    // No SMTP configured yet (backlog item): return the raw token once so an admin can share the invite link manually.
    return { ...invitation, token };
  })
  .delete('/api/v1/tenant/invitations/:id', async ({ params, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const deleted = await deleteInvitation(tenant.tenantId, params.id);
    if (!deleted) {
      set.status = 404;
      return { error: 'invitation not found' };
    }
    return { deleted: true };
  })
  .get('/api/v1/cloud-accounts', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return { accounts: (await listCloudAccounts(tenant.tenantId)) ?? [] };
  })
  .post('/api/v1/cloud-accounts', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const input = body as { provider?: unknown; accountId?: unknown; displayName?: unknown; regions?: unknown; credential?: unknown };
    const provider = typeof input.provider === 'string' ? input.provider : '';
    const accountId = typeof input.accountId === 'string' ? input.accountId.trim() : '';
    const displayName = typeof input.displayName === 'string' ? input.displayName.trim() : '';
    const regions = Array.isArray(input.regions) ? input.regions.filter((region): region is string => typeof region === 'string') : [];
    if (!CLOUD_PROVIDERS.includes(provider as typeof CLOUD_PROVIDERS[number]) || !accountId || !displayName || typeof input.credential !== 'object' || input.credential === null) {
      set.status = 400;
      return { error: 'invalid cloud account payload' };
    }
    let credentialRef: string;
    try {
      credentialRef = encryptSecret(JSON.stringify(input.credential));
    } catch (error) {
      set.status = 503;
      return { error: error instanceof Error ? error.message : 'credential encryption unavailable' };
    }
    let account;
    try {
      account = await insertCloudAccount(tenant.tenantId, { provider, accountId, displayName, regions, credentialRef });
    } catch {
      set.status = 409;
      return { error: 'cloud account already registered for this provider/account id' };
    }
    if (!account) {
      set.status = 503;
      return { error: 'cloud account storage is unavailable' };
    }
    return account;
  })
  .put('/api/v1/cloud-accounts/:id', async ({ params, body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const input = body as { displayName?: unknown; regions?: unknown; enabled?: unknown; credential?: unknown };
    const displayName = typeof input.displayName === 'string' ? input.displayName.trim() : '';
    const regions = Array.isArray(input.regions) ? input.regions.filter((region): region is string => typeof region === 'string') : [];
    const enabled = typeof input.enabled === 'boolean' ? input.enabled : true;
    if (!displayName) {
      set.status = 400;
      return { error: 'display name is required' };
    }
    let credentialRef: string | undefined;
    if (input.credential !== undefined) {
      if (typeof input.credential !== 'object' || input.credential === null) {
        set.status = 400;
        return { error: 'invalid credential payload' };
      }
      try {
        credentialRef = encryptSecret(JSON.stringify(input.credential));
      } catch (error) {
        set.status = 503;
        return { error: error instanceof Error ? error.message : 'credential encryption unavailable' };
      }
    }
    const account = await updateCloudAccount(tenant.tenantId, params.id, { displayName, regions, enabled, credentialRef });
    if (!account) {
      set.status = 404;
      return { error: 'cloud account not found' };
    }
    return account;
  })
  .delete('/api/v1/cloud-accounts/:id', async ({ params, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const deleted = await deleteCloudAccount(tenant.tenantId, params.id);
    if (!deleted) {
      set.status = 404;
      return { error: 'cloud account not found' };
    }
    return { deleted: true };
  })
  .post('/api/v1/cloud-accounts/:id/test', async ({ params, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const account = await getCloudAccountCredential(tenant.tenantId, params.id);
    if (!account) {
      set.status = 404;
      return { error: 'cloud account not found' };
    }
    try {
      const credential = JSON.parse(decryptSecret(account.credentialRef));
      await testCloudAccountConnection(account.provider as 'aws' | 'azure' | 'gcp', credential, account.accountId);
      await updateCloudAccountHealth(tenant.tenantId, params.id, { status: 'healthy' });
      return { status: 'healthy' };
    } catch (error) {
      const message = error instanceof Error ? error.message : 'connection test failed';
      await updateCloudAccountHealth(tenant.tenantId, params.id, { status: 'error', lastError: message });
      set.status = 502;
      return { status: 'error', error: message };
    }
  })
  .get('/api/v1/identity-providers', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return { providers: (await listIdentityProviders(tenant.tenantId)) ?? [] };
  })
  .post('/api/v1/identity-providers', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const input = body as { kind?: unknown; displayName?: unknown; baseUrl?: unknown; realmOrTenant?: unknown; region?: unknown; clientId?: unknown; credential?: unknown };
    const kind = typeof input.kind === 'string' ? input.kind : '';
    const displayName = typeof input.displayName === 'string' ? input.displayName.trim() : '';
    if (!IDENTITY_PROVIDER_KINDS.includes(kind as typeof IDENTITY_PROVIDER_KINDS[number]) || !displayName || typeof input.credential !== 'object' || input.credential === null) {
      set.status = 400;
      return { error: 'invalid identity provider payload' };
    }
    let credentialRef: string;
    try {
      credentialRef = encryptSecret(JSON.stringify(input.credential));
    } catch (error) {
      set.status = 503;
      return { error: error instanceof Error ? error.message : 'credential encryption unavailable' };
    }
    const provider = await insertIdentityProvider(tenant.tenantId, {
      kind,
      displayName,
      baseUrl: typeof input.baseUrl === 'string' ? input.baseUrl : undefined,
      realmOrTenant: typeof input.realmOrTenant === 'string' ? input.realmOrTenant : undefined,
      region: typeof input.region === 'string' ? input.region : undefined,
      clientId: typeof input.clientId === 'string' ? input.clientId : undefined,
      credentialRef,
    });
    if (!provider) {
      set.status = 503;
      return { error: 'identity provider storage is unavailable' };
    }
    return provider;
  })
  .put('/api/v1/identity-providers/:id', async ({ params, body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const input = body as { displayName?: unknown; baseUrl?: unknown; realmOrTenant?: unknown; region?: unknown; clientId?: unknown; enabled?: unknown; credential?: unknown };
    const displayName = typeof input.displayName === 'string' ? input.displayName.trim() : '';
    if (!displayName) {
      set.status = 400;
      return { error: 'display name is required' };
    }
    let credentialRef: string | undefined;
    if (input.credential !== undefined) {
      if (typeof input.credential !== 'object' || input.credential === null) {
        set.status = 400;
        return { error: 'invalid credential payload' };
      }
      try {
        credentialRef = encryptSecret(JSON.stringify(input.credential));
      } catch (error) {
        set.status = 503;
        return { error: error instanceof Error ? error.message : 'credential encryption unavailable' };
      }
    }
    const provider = await updateIdentityProvider(tenant.tenantId, params.id, {
      displayName,
      baseUrl: typeof input.baseUrl === 'string' ? input.baseUrl : undefined,
      realmOrTenant: typeof input.realmOrTenant === 'string' ? input.realmOrTenant : undefined,
      region: typeof input.region === 'string' ? input.region : undefined,
      clientId: typeof input.clientId === 'string' ? input.clientId : undefined,
      enabled: typeof input.enabled === 'boolean' ? input.enabled : true,
      credentialRef,
    });
    if (!provider) {
      set.status = 404;
      return { error: 'identity provider not found' };
    }
    return provider;
  })
  .delete('/api/v1/identity-providers/:id', async ({ params, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const deleted = await deleteIdentityProvider(tenant.tenantId, params.id);
    if (!deleted) {
      set.status = 404;
      return { error: 'identity provider not found' };
    }
    return { deleted: true };
  })
  .post('/api/v1/identity-providers/:id/test', async ({ params, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const row = await getIdentityProviderCredential(tenant.tenantId, params.id);
    if (!row) {
      set.status = 404;
      return { error: 'identity provider not found' };
    }
    try {
      const decrypted = decryptSecret(row.credentialRef);
      const config = buildIdentityProviderConfig(row, decrypted);
      await testIdentityProviderConnection(config);
      await updateIdentityProviderHealth(tenant.tenantId, params.id, { status: 'healthy' });
      return { status: 'healthy' };
    } catch (error) {
      const message = error instanceof Error ? error.message : 'connection test failed';
      await updateIdentityProviderHealth(tenant.tenantId, params.id, { status: 'error', lastError: message });
      set.status = 502;
      return { status: 'error', error: message };
    }
  })
  .get('/api/v1/services/health', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const [heartbeats, cloudAccounts, identityProviders] = await Promise.all([
      listWorkerHeartbeats(),
      listCloudAccounts(tenant.tenantId),
      listIdentityProviders(tenant.tenantId),
    ]);
    const STALE_HEARTBEAT_MS = 30_000;
    const heartbeatFor = (service: string) => {
      const row = heartbeats.find((entry) => entry.service === service);
      if (!row) return { status: 'unknown' as const, detail: {}, lastError: null, updatedAt: null };
      const stale = Date.now() - Date.parse(row.updatedAt) > STALE_HEARTBEAT_MS;
      return { status: stale ? ('unknown' as const) : (row.status as 'healthy' | 'unhealthy'), detail: row.detail, lastError: row.lastError, updatedAt: row.updatedAt };
    };
    return {
      durtwall: heartbeatFor('durtwall'),
      durtguardian: { ...heartbeatFor('durtguardian'), accounts: cloudAccounts ?? [] },
      durtscope: { ...heartbeatFor('durtscope'), providers: identityProviders ?? [] },
      durtmask: { ...heartbeatFor('durtmask'), feed: darkWebStatus() },
    };
  })
  .post('/api/v1/honeytokens/callback', async ({ body, set }) => {
    try {
      const event = recordHoneytokenCallback(body);
      const tenantId = decodeHoneytokenTenantId(event.token);
      if (tenantId) {
        const isFirstUse = await recordHoneytokenEvent(event.token, tenantId);
        const config = await getPersistedConfig(tenantId);
        if (isFirstUse && config?.alertWebhookUrl) {
          void sendWebhookAlert(config.alertWebhookUrl, `DurtOne: um honeytoken foi usado pela primeira vez (origem: ${event.source ?? 'desconhecida'}) - isso costuma indicar uma credencial vazada sendo explorada por um atacante.`);
        }
        await recordAuditLog({
          tenantId,
          actorType: 'system',
          actorId: 'honeytoken-callback',
          action: 'honeytoken.triggered',
          metadata: { source: event.source ?? null, isFirstUse },
        });
      }
      return { accepted: true, event };
    } catch {
      set.status = 400;
      return { error: 'invalid honeytoken callback' };
    }
  })
  .get('/api/v1/honeytokens/callbacks', () => ({ events: listHoneytokenCallbacks() }))

  // ─── DurtMask — Privacidade Corporativa ─────────────────────────────────
  .post('/api/v1/durtmask/anonymize', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    try {
      const input = body as Parameters<typeof handleAnonymize>[0];
      // Presidio sidecar quando configurado (PRESIDIO_URL); fallback engine própria.
      if (isPresidioConfigured()) {
        return await anonymizeWithPresidio(input);
      }
      return handleAnonymize(input);
    } catch (error) {
      set.status = 400;
      return { error: error instanceof Error ? error.message : 'invalid anonymization request' };
    }
  })
  .get('/api/v1/durtmask/proxy', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    const config = await getPersistedConfig(tenant.tenantId);
    const defaults = getDefaultProxyConfig();
    const proxyConfig = ((config?.settings as Record<string, unknown>)?.durtmask as Record<string, unknown>)?.proxy as Record<string, unknown> ?? {};
    // Merge defaults with persisted config — persisted values take precedence.
    // Password is masked in the response for security.
    const merged = { ...defaults, ...proxyConfig };
    return {
      ...merged,
      providerPassword: merged.providerPassword ? '••••••••' : '',
    };
  })
  .put('/api/v1/durtmask/proxy', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    try {
      const input = body as { enabled?: boolean; currentRegion?: string; provider?: string; providerHost?: string; providerPort?: number; providerUsername?: string; providerPassword?: string };
      const config = await getPersistedConfig(tenant.tenantId);
      const defaults = getDefaultProxyConfig();
      const existingSettings = (config?.settings as Record<string, unknown>) ?? {};
      const durtmaskSettings = (existingSettings as { durtmask?: Record<string, unknown> })?.durtmask ?? {};
      const currentProxy = (durtmaskSettings.proxy as Record<string, unknown>) ?? {};
      // Don't overwrite password with masked value
      const inputClean = { ...input };
      if (inputClean.providerPassword === '••••••••') delete inputClean.providerPassword;
      const updated = { ...defaults, ...currentProxy, ...inputClean };
      try {
        await persistConfig(tenant.tenantId, {
          upstream: config?.upstream ?? 'direct',
          mode: (config?.mode as 'block' | 'monitor') ?? 'monitor',
          settings: { ...existingSettings, durtmask: { ...durtmaskSettings, proxy: updated } },
        });
      } catch {
        // Persistência opcional (pode falhar sem banco)
      }
      return updated;
    } catch (error) {
      set.status = 500;
      return { error: error instanceof Error ? error.message : 'internal error' };
    }
  })
  .post('/api/v1/durtmask/proxy/test', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    try {
      const config = await getPersistedConfig(tenant.tenantId);
      const defaults = getDefaultProxyConfig();
      const savedProxy = ((config?.settings as Record<string, unknown>)?.durtmask as Record<string, unknown>)?.proxy as Record<string, unknown> ?? {};
      const merged = { ...defaults, ...savedProxy, enabled: true } as Parameters<typeof testProxyConnection>[0];
      const result = await testProxyConnection(merged);
      const updated = { ...merged, lastVerifiedEgressIp: result.egressIp, lastVerifiedAt: new Date().toISOString() };
      const existingSettings = (config?.settings as Record<string, unknown>) ?? {};
      const durtmaskSettings = (existingSettings.durtmask as Record<string, unknown>) ?? {};
      try {
        await persistConfig(tenant.tenantId, {
          upstream: config?.upstream ?? 'direct',
          mode: (config?.mode as 'block' | 'monitor') ?? 'monitor',
          settings: { ...existingSettings, durtmask: { ...durtmaskSettings, proxy: updated } },
        });
      } catch {
        // Persistência opcional
      }
      return { success: true, egressIp: result.egressIp, latencyMs: result.latencyMs, provider: result.provider };
    } catch (error) {
      set.status = 503;
      return { success: false, error: error instanceof Error ? error.message : 'proxy test failed' };
    }
  })
  .get('/api/v1/durtmask/leaks', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return { leaks: listLeaks(), feed: darkWebStatus() };
  })
  .get('/api/v1/durtmask/feed/status', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    return darkWebStatus();
  })
  .post('/api/v1/durtmask/feed/poll', async ({ request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    if (!isDarkWebFeedConfigured()) {
      set.status = 400;
      return { error: 'DARKWEB_FEED_URL is not configured - add it to the API env' };
    }
    const result = await pollDarkWebFeed();
    return { ...result, feed: darkWebStatus() };
  })
  .post('/api/v1/durtmask/leaks/ingest', async ({ body, request, set }) => {
    const tenant = await requireTenant(request);
    if (!tenant.ok) {
      set.status = tenant.status;
      return { error: tenant.error };
    }
    try {
      const input = body as { source?: string; severity?: string; title?: string; description?: string; dataTypes?: string[]; matchedDomains?: string[]; matchedEmails?: string[] };
      if (!input.source || !input.severity || !input.title) {
        set.status = 400;
        return { error: 'source, severity and title are required' };
      }
      const leak = ingestLeak({
        source: input.source,
        severity: input.severity as 'critical' | 'high' | 'medium' | 'low',
        title: input.title,
        description: input.description ?? '',
        dataTypes: input.dataTypes ?? [],
        status: 'new',
        matchedDomains: input.matchedDomains ?? [],
        matchedEmails: input.matchedEmails ?? [],
      });
      return { leak };
    } catch (error) {
      set.status = 400;
      return { error: error instanceof Error ? error.message : 'invalid leak data' };
    }
  })
  .listen(port);

console.log(`DurtOne API listening on http://localhost:${app.server?.port}`);