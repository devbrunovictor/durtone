import postgres from 'postgres';
import { createHash } from 'node:crypto';
import { hasOpenApiForTenant, isDocumentedForTenant } from './discovery';

let sql: ReturnType<typeof postgres> | undefined;

/**
 * Escapes a value for embedding as a PostgreSQL JSON literal in raw SQL.
 * Defense-in-depth: escapa backslashes PRIMEIRO (para que sequences como \'
 * não bypass o escape de aspas), depois aspas simples.
 * NOTA: Idealmente todos os call sites devem usar queries parametrizadas.
 * Esta função é um stop-gap enquanto migramos para Drizzle ORM.
 */
function jsonLiteral(value: unknown) {
  return JSON.stringify(value).replaceAll('\\', '\\\\').replaceAll("'", "''");
}

function database() {
  if (!process.env.DATABASE_URL) return undefined;
  sql ??= postgres(process.env.DATABASE_URL, { max: 5, connect_timeout: 10 });
  return sql;
}

export type PersistedConfig = {
  upstream: string;
  mode: string;
  alertWebhookUrl?: string;
  customRules?: string | null;
  customRulesError?: string | null;
  settings?: Record<string, unknown>;
  honeypotMode?: string;
  honeypotStaticTemplate?: { status: number; body: string } | null;
  ipBlockTtlSeconds?: number;
  probeWhitelist?: string;
};

export type PersistedEndpoint = {
  method: string;
  path: string;
  count: number;
  statusCodes: Record<string, number>;
  documented: boolean;
  shadow: boolean;
  responseShape?: Record<string, string>;
  responseContentType?: string | null;
  securityHeaders?: { present: string[]; missing: string[] } | null;
};

export type PersistedRequestLog = {
  id: string;
  method: string;
  path: string;
  status: number;
  remoteIp: string | null;
  blocked: boolean;
  reason: string | null;
  timestamp: string;
};

export type PersistedScan = {
  provider: string;
  accountId: string;
  timestamp: string;
  findings: unknown[];
  baselineHash?: string;
  drifts?: Array<{ kind: 'changed' | 'new' | 'missing'; resource: string; before?: string; after?: string }>;
};

export async function getPersistedConfig(tenantId: string): Promise<PersistedConfig | undefined> {
  const client = database();
  if (!client) return undefined;

  const rows = await client<PersistedConfig[]>`
    select upstream, mode, alert_webhook_url as "alertWebhookUrl", custom_rules as "customRules",
      custom_rules_error as "customRulesError", settings, honeypot_mode as "honeypotMode",
      honeypot_static_template as "honeypotStaticTemplate", ip_block_ttl_seconds as "ipBlockTtlSeconds",
      probe_whitelist as "probeWhitelist"
    from configs
    where tenant_id = ${tenantId}
    order by updated_at desc
    limit 1
  `;
  return rows[0];
}

export async function persistLogs(tenantId: string, logs: Array<{ method: string; path: string; status: number; blocked: boolean; reason: string; remoteIp?: string }>) {
  const client = database();
  if (!client || !tenantId || logs.length === 0) return false;

  const rows = logs.map((log) => ({
    tenant_id: tenantId,
    method: log.method,
    path: log.path,
    status: log.status,
    remote_ip: log.remoteIp ?? null,
    blocked: log.blocked,
    reason: log.reason,
  }));

  await client`insert into logs ${client(rows)};`;
  return true;
}

export async function persistConfig(tenantId: string, config: PersistedConfig) {
  const client = database();
  if (!client || !tenantId) return false;

  await client.unsafe(
    `insert into configs (tenant_id, upstream, mode, alert_webhook_url, custom_rules, settings, honeypot_mode, honeypot_static_template, ip_block_ttl_seconds, probe_whitelist)
     values ($1, $2, $3, $4, $5, '${jsonLiteral(config.settings ?? {})}'::jsonb, $6, '${jsonLiteral(config.honeypotStaticTemplate ?? null)}'::jsonb, $7, $8)`,
    [
      tenantId,
      config.upstream,
      config.mode,
      config.alertWebhookUrl ?? null,
      config.customRules ?? null,
      config.honeypotMode ?? 'dynamic',
      config.ipBlockTtlSeconds ?? 86400,
      config.probeWhitelist ?? null,
    ],
  );
  return true;
}

/**
 * Records whether a tenant's custom WAF rules compiled on DurtWall's most recent poll (see
 * apps/durtwall's routing.go/wafCache) - reported back over the same edge heartbeat, since it's
 * DurtWall (not the API) that actually knows if Coraza accepted the SecLang text. Updates the
 * latest config row in place rather than inserting a new one - this is status metadata about an
 * existing config, not a new tenant edit.
 */
export async function updateConfigRulesStatus(tenantId: string, error: string | null) {
  const client = database();
  if (!client) return false;
  await client`
    update configs set custom_rules_error = ${error}
    where id = (select id from configs where tenant_id = ${tenantId} order by updated_at desc limit 1)
  `;
  return true;
}

export type PersistedSubscription = {
  plan: string;
  status: string;
  provider: string;
  providerSubscriptionId: string | null;
  currentPeriodEnd: string | null;
};

export async function getTenantSubscription(tenantId: string): Promise<PersistedSubscription | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client<PersistedSubscription[]>`
    select plan, status, provider, provider_subscription_id as "providerSubscriptionId", current_period_end as "currentPeriodEnd"
    from subscriptions where tenant_id = ${tenantId}
  `;
  return row;
}

/** Upserts the tenant's single subscription row from a checkout creation or a webhook event. */
export async function upsertSubscription(tenantId: string, input: { plan: string; status: string; provider: string; providerSubscriptionId?: string; currentPeriodEnd?: string | null }) {
  const client = database();
  if (!client) return false;
  await client`
    insert into subscriptions (tenant_id, plan, status, provider, provider_subscription_id, current_period_end)
    values (${tenantId}, ${input.plan}, ${input.status}, ${input.provider}, ${input.providerSubscriptionId ?? null}, ${input.currentPeriodEnd ?? null})
    on conflict (tenant_id) do update set
      plan = excluded.plan, status = excluded.status, provider = excluded.provider,
      provider_subscription_id = coalesce(excluded.provider_subscription_id, subscriptions.provider_subscription_id),
      current_period_end = excluded.current_period_end, updated_at = now()
  `;
  return true;
}

export async function closeStorage() {
  if (sql) await sql.end({ timeout: 1 });
  sql = undefined;
}

export async function persistEndpoints(tenantId: string, endpoints: PersistedEndpoint[]) {
  const client = database();
  if (!client || !tenantId) return false;

  // Batch upsert — substitui N+1 queries (SELECT + INSERT/UPDATE por endpoint)
  // por um único INSERT ... ON CONFLICT DO UPDATE por endpoint.
  for (const endpoint of endpoints) {
    await client.unsafe(
      `insert into endpoints (tenant_id, method, path, count, status_codes, documented, shadow)
       values ($1, $2, $3, $4, '${jsonLiteral(endpoint.statusCodes)}'::jsonb, $5, $6)
       on conflict (tenant_id, method, path) do update set
         count = excluded.count,
         status_codes = excluded.status_codes,
         documented = excluded.documented,
         shadow = excluded.shadow,
         updated_at = now()`,
      [tenantId, endpoint.method, endpoint.path, endpoint.count, endpoint.documented, endpoint.shadow],
    );
  }
  return true;
}

export async function listPersistedEndpoints(tenantId: string): Promise<PersistedEndpoint[] | undefined> {
  const client = database();
  if (!client) return undefined;
  return client<PersistedEndpoint[]>`
    select method, path, count, status_codes as "statusCodes", documented, shadow,
      response_shape as "responseShape", response_content_type as "responseContentType", security_headers as "securityHeaders"
    from endpoints where tenant_id = ${tenantId}
    order by path asc, method asc
  `;
}

export async function listPersistedLogs(tenantId: string, limit = 1000, offset = 0): Promise<PersistedRequestLog[] | undefined> {
  const client = database();
  if (!client) return undefined;
  return client<PersistedRequestLog[]>`
    select id, method, path, status, remote_ip as "remoteIp", blocked, reason, created_at as "timestamp"
    from logs where tenant_id = ${tenantId}
    order by created_at desc limit ${limit} offset ${offset}
  `;
}

export async function getPersistedDiscoveryStats(tenantId: string) {
  const client = database();
  if (!client) return undefined;
  const [requestStats] = await client<{ totalRequests: number; blockedRequests: number; errorRequests: number }[]>`
    select count(*)::int as "totalRequests", count(*) filter (where blocked)::int as "blockedRequests",
      count(*) filter (where reason = 'waf_error')::int as "errorRequests"
    from logs where tenant_id = ${tenantId}
  `;
  const [endpointStats] = await client<{ discoveredEndpoints: number; shadowApis: number }[]>`
    select count(*)::int as "discoveredEndpoints", count(*) filter (where shadow)::int as "shadowApis"
    from endpoints where tenant_id = ${tenantId}
  `;
  const config = await getPersistedConfig(tenantId);
  // surfaceBadgeEnabled controls whether the nav shows the Shadow-API counter badge - a
  // tenant preference, off by default (see dashboard layout/surface page).
  const tenant = await getTenant(tenantId);
  const surfaceBadgeEnabled = tenant?.settings?.surfaceBadgeEnabled === true;
  return {
    totalRequests: requestStats?.totalRequests ?? 0,
    blockedRequests: requestStats?.blockedRequests ?? 0,
    errorRequests: requestStats?.errorRequests ?? 0,
    mode: config?.mode ?? 'monitor',
    discoveredEndpoints: endpointStats?.discoveredEndpoints ?? 0,
    shadowApis: endpointStats?.shadowApis ?? 0,
    surfaceBadgeEnabled,
  };
}

export async function persistScan(tenantId: string, scan: PersistedScan) {
  const client = database();
  if (!client || !tenantId) return false;
  const [row] = await client.unsafe<{ id: string }[]>(
    `insert into scans (tenant_id, provider, account_id, status, findings, baseline_hash) values ($1, $2, $3, 'complete', '${jsonLiteral(scan.findings)}'::jsonb, $4) returning id`,
    [tenantId, scan.provider, scan.accountId, scan.baselineHash ?? null],
  );
  if (!row) return false;
  for (const drift of scan.drifts ?? []) {
    await client.unsafe(
      `insert into drifts (tenant_id, scan_id, resource, before, after) values ($1, $2, $3, '${jsonLiteral(drift.before ? { status: drift.before } : {})}'::jsonb, '${jsonLiteral(drift.after ? { status: drift.after } : {})}'::jsonb)`,
      [tenantId, row.id, drift.resource],
    );
  }
  return true;
}

export async function getPersistedCspmSummary(tenantId: string) {
  const client = database();
  if (!client) return undefined;
  const [scan] = await client<{ provider: string; accountId: string; findings: unknown; createdAt: string }[]>`
    select provider, account_id as "accountId", findings, created_at as "createdAt"
    from scans where tenant_id = ${tenantId}
    order by created_at desc limit 1
  `;
  if (!scan) return undefined;
  const findings = Array.isArray(scan.findings) ? scan.findings as Array<{ status?: string; severity?: string; resource?: string }> : [];
  const passChecks = findings.filter((finding) => String(finding.status ?? '').toUpperCase() === 'PASS').length;
  const failChecks = findings.filter((finding) => String(finding.status ?? '').toUpperCase() === 'FAIL').length;
  const criticalFindings = findings.filter((finding) => String(finding.severity ?? '').toUpperCase() === 'CRITICAL').length;
  const drifts = await client<{ kind: 'changed' | 'new' | 'missing'; resource: string; before?: string; after?: string }[]>`
    select case when before->>'status' is null then 'new' when after->>'status' is null then 'missing' else 'changed' end as kind,
      resource, before->>'status' as before, after->>'status' as after
    from drifts where tenant_id = ${tenantId} order by created_at desc limit 100
  `;
  return {
    provider: scan.provider,
    accountId: scan.accountId,
    postureScore: findings.length ? Math.round((passChecks / findings.length) * 100) : 0,
    totalChecks: findings.length,
    passChecks,
    failChecks,
    criticalFindings,
    driftCount: drifts.length,
    lastScanAt: scan.createdAt,
    drifts,
  };
}

export type PersistedIdentityCredential = {
  id: string;
  kind: string;
  externalId: string;
  status: string;
  createdExternallyAt: string | null;
};

export type PersistedIdentity = {
  id: string;
  providerId: string;
  providerKind: string;
  externalId: string;
  name: string;
  kind: string;
  status: 'active' | 'suspended' | 'inactive';
  permissions: string[];
  ipAddresses: string[];
  riskScore: number;
  lastSeenAt: string | null;
  credentials: PersistedIdentityCredential[];
};

export async function listPersistedIdentities(tenantId: string): Promise<PersistedIdentity[] | undefined> {
  const client = database();
  if (!client) return undefined;
  const rows = await client<Omit<PersistedIdentity, 'credentials'>[]>`
    select i.id, i.provider_id as "providerId", ip.kind as "providerKind", i.external_id as "externalId",
      i.name, i.kind, i.status, i.permissions, i.ip_addresses as "ipAddresses", i.risk_score as "riskScore",
      i.last_seen_at as "lastSeenAt"
    from identities i
    join identity_providers ip on ip.id = i.provider_id
    where i.tenant_id = ${tenantId}
    order by i.risk_score desc, i.name asc
  `;
  if (rows.length === 0) return [];

  const credentialRows = await client<Array<PersistedIdentityCredential & { identityId: string }>>`
    select identity_id as "identityId", id, kind, external_id as "externalId", status, created_externally_at as "createdExternallyAt"
    from identity_credentials
    where tenant_id = ${tenantId}
    order by created_externally_at asc nulls last
  `;
  const credentialsByIdentity = new Map<string, PersistedIdentityCredential[]>();
  for (const row of credentialRows) {
    const list = credentialsByIdentity.get(row.identityId) ?? [];
    list.push({ id: row.id, kind: row.kind, externalId: row.externalId, status: row.status, createdExternallyAt: row.createdExternallyAt });
    credentialsByIdentity.set(row.identityId, list);
  }
  return rows.map((row) => ({ ...row, credentials: credentialsByIdentity.get(row.id) ?? [] }));
}

export async function getPersistedIdentityHygiene(tenantId: string) {
  const client = database();
  if (!client) return undefined;
  const [row] = await client<{ totalIdentities: number; highRiskIdentities: number; staleIdentities: number }[]>`
    select count(*)::int as "totalIdentities",
      count(*) filter (where risk_score >= 70)::int as "highRiskIdentities",
      count(*) filter (where last_seen_at is not null and last_seen_at < now() - interval '30 days')::int as "staleIdentities"
    from identities where tenant_id = ${tenantId}
  `;
  return {
    totalIdentities: row?.totalIdentities ?? 0,
    highRiskIdentities: row?.highRiskIdentities ?? 0,
    staleIdentities: row?.staleIdentities ?? 0,
  };
}

export type IdentityForRevoke = {
  id: string;
  externalId: string;
  name: string;
  kind: string;
  baseUrl: string | null;
  realmOrTenant: string | null;
  region: string | null;
  clientId: string | null;
  credentialRef: string;
};

export async function getIdentityForRevoke(tenantId: string, identityId: string): Promise<IdentityForRevoke | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client<IdentityForRevoke[]>`
    select i.id, i.external_id as "externalId", i.name,
      ip.kind, ip.base_url as "baseUrl", ip.realm_or_tenant as "realmOrTenant",
      ip.region, ip.client_id as "clientId", ip.credential_ref as "credentialRef"
    from identities i
    join identity_providers ip on ip.id = i.provider_id
    where i.tenant_id = ${tenantId} and i.id = ${identityId}
    limit 1
  `;
  return row;
}

export async function updateIdentityStatus(id: string, status: string) {
  const client = database();
  if (!client) return false;
  await client`update identities set status = ${status}, updated_at = now() where id = ${id}`;
  return true;
}

export type AuditLogInput = {
  tenantId: string;
  actorType: 'user' | 'agent' | 'system';
  actorId: string;
  action: string;
  targetType?: string;
  targetId?: string;
  metadata?: Record<string, unknown>;
};

export async function recordAuditLog(input: AuditLogInput) {
  const client = database();
  if (!client) return undefined;
  const [last] = await client<{ hash: string }[]>`
    select hash from audit_logs where tenant_id = ${input.tenantId} order by created_at desc limit 1
  `;
  const previousHash = last?.hash ?? null;
  const metadata = input.metadata ?? {};
  const hash = createHash('sha256').update(JSON.stringify({
    tenantId: input.tenantId,
    actorType: input.actorType,
    actorId: input.actorId,
    action: input.action,
    targetType: input.targetType ?? null,
    targetId: input.targetId ?? null,
    metadata,
    previousHash,
  })).digest('hex');

  await client.unsafe(
    `insert into audit_logs (tenant_id, actor_type, actor_id, action, target_type, target_id, metadata, previous_hash, hash)
     values ($1, $2, $3, $4, $5, $6, '${jsonLiteral(metadata)}'::jsonb, $7, $8)`,
    [input.tenantId, input.actorType, input.actorId, input.action, input.targetType ?? null, input.targetId ?? null, previousHash, hash],
  );
  return { hash, previousHash };
}

export type PersistedCorrelation = {
  id: string;
  source: string;
  result: Record<string, unknown>;
  createdAt: string;
};

export async function listCorrelations(tenantId: string, limit = 100): Promise<PersistedCorrelation[] | undefined> {
  const client = database();
  if (!client) return undefined;
  return client<PersistedCorrelation[]>`
    select id, metadata->>'source' as "source", metadata->'result' as "result", created_at as "createdAt"
    from audit_logs
    where tenant_id = ${tenantId} and action = 'correlation.detected'
    order by created_at desc
    limit ${limit}
  `;
}

export type PersistedDomain = {
  id: string;
  tenantId: string;
  hostname: string;
  status: string;
  certificateStatus: string | null;
  errorMessage: string | null;
  createdAt: string;
  updatedAt: string;
};

export async function insertDomain(tenantId: string, hostname: string): Promise<PersistedDomain | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client<PersistedDomain[]>`
    insert into domains (tenant_id, hostname)
    values (${tenantId}, ${hostname})
    returning id, tenant_id as "tenantId", hostname, status, certificate_status as "certificateStatus",
      error_message as "errorMessage", created_at as "createdAt", updated_at as "updatedAt"
  `;
  return row;
}

export async function listDomains(tenantId: string): Promise<PersistedDomain[] | undefined> {
  const client = database();
  if (!client) return undefined;
  return client<PersistedDomain[]>`
    select id, tenant_id as "tenantId", hostname, status, certificate_status as "certificateStatus",
      error_message as "errorMessage", created_at as "createdAt", updated_at as "updatedAt"
    from domains where tenant_id = ${tenantId} order by created_at asc
  `;
}

export async function getDomain(tenantId: string, id: string): Promise<PersistedDomain | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client<PersistedDomain[]>`
    select id, tenant_id as "tenantId", hostname, status, certificate_status as "certificateStatus",
      error_message as "errorMessage", created_at as "createdAt", updated_at as "updatedAt"
    from domains where tenant_id = ${tenantId} and id = ${id}
    limit 1
  `;
  return row;
}

export async function deleteDomain(tenantId: string, id: string): Promise<boolean> {
  const client = database();
  if (!client) return false;
  const result = await client`delete from domains where tenant_id = ${tenantId} and id = ${id}`;
  return result.count > 0;
}

export async function updateDomainStatus(id: string, status: string, certificateStatus?: string, errorMessage?: string | null) {
  const client = database();
  if (!client) return false;
  await client`
    update domains set status = ${status}, certificate_status = ${certificateStatus ?? null},
      error_message = ${errorMessage ?? null}, updated_at = now()
    where id = ${id}
  `;
  return true;
}

export async function listPendingDomains(): Promise<PersistedDomain[] | undefined> {
  const client = database();
  if (!client) return undefined;
  return client<PersistedDomain[]>`
    select id, tenant_id as "tenantId", hostname, status, certificate_status as "certificateStatus",
      error_message as "errorMessage", created_at as "createdAt", updated_at as "updatedAt"
    from domains where status in ('pending_dns', 'pending_certificate')
    order by updated_at asc
  `;
}

export type EdgeRouteEndpointHint = {
  method: string;
  path: string;
  documented: boolean;
  responseShape: Record<string, string>;
  responseContentType?: string | null;
  securityHeaders?: { present: string[]; missing: string[] } | null;
};

export type EdgeRoute = {
  hostname: string;
  tenantId: string;
  upstream: string;
  mode: string;
  alertWebhookUrl: string | null;
  customRules: string | null;
  settings: Record<string, unknown>;
  honeypotMode: string;
  honeypotStaticTemplate: { status: number; body: string } | null;
  knownEndpoints: EdgeRouteEndpointHint[];
  blockedIps: string[];
  probeWhitelist: string[];
};

// Splits a tenant's newline-separated probe-whitelist textarea (dashboard WAF "Decepção" tab)
// into a clean array for DurtWall - trims each line and drops empties, so a stray blank line
// doesn't become a whitelist entry that matches nothing (or, if ever misused, everything).
function parseProbeWhitelist(raw: string | null): string[] {
  if (!raw) return [];
  return raw.split('\n').map((line) => line.trim()).filter(Boolean);
}

const MAX_KNOWN_ENDPOINTS_PER_TENANT = 200;
const MAX_BLOCKED_IPS_PER_TENANT = 5000;

/**
 * Active domain -> tenant config mapping the durtwall edge fleet polls to know how to route each
 * Host. Also attaches each tenant's DurtShield-discovered endpoints (`knownEndpoints`), capped per
 * tenant and ordered by observation count - the synthetic honeypot (apps/durtwall/honeypot.go)
 * uses these to shape decoy responses after the tenant's real API instead of a generic fake - and
 * the tenant's currently-active (non-expired) blocked IPs, so every fleet instance rejects a
 * malicious IP within one poll cycle of any instance reporting it (see the edge heartbeat handler).
 */
export async function listActiveRoutes(): Promise<EdgeRoute[]> {
  const client = database();
  if (!client) return [];
  const routes = await client<Array<Omit<EdgeRoute, 'knownEndpoints' | 'blockedIps' | 'probeWhitelist'> & { probeWhitelist: string | null }>>`
    select d.hostname, d.tenant_id as "tenantId", c.upstream, c.mode,
      c.alert_webhook_url as "alertWebhookUrl", c.custom_rules as "customRules", c.settings,
      c.honeypot_mode as "honeypotMode", c.honeypot_static_template as "honeypotStaticTemplate",
      c.probe_whitelist as "probeWhitelist"
    from domains d
    join lateral (
      select upstream, mode, alert_webhook_url, custom_rules, settings, honeypot_mode, honeypot_static_template, probe_whitelist
      from configs
      where tenant_id = d.tenant_id
      order by updated_at desc
      limit 1
    ) c on true
    where d.status = 'active'
  `;
  if (routes.length === 0) return [];

  const tenantIds = [...new Set(routes.map((route) => route.tenantId))];
  const endpointRows = await client<Array<EdgeRouteEndpointHint & { tenantId: string }>>`
    select tenant_id as "tenantId", method, path, documented, response_shape as "responseShape",
      response_content_type as "responseContentType", security_headers as "securityHeaders"
    from endpoints
    where tenant_id = any(${tenantIds})
    order by count desc
  `;
  const endpointsByTenant = new Map<string, EdgeRouteEndpointHint[]>();
  for (const row of endpointRows) {
    const list = endpointsByTenant.get(row.tenantId) ?? [];
    if (list.length < MAX_KNOWN_ENDPOINTS_PER_TENANT) {
      list.push({ method: row.method, path: row.path, documented: row.documented, responseShape: row.responseShape, responseContentType: row.responseContentType, securityHeaders: row.securityHeaders });
      endpointsByTenant.set(row.tenantId, list);
    }
  }

  const blockedRows = await client<Array<{ tenantId: string; ip: string }>>`
    select tenant_id as "tenantId", ip
    from blocked_ips
    where tenant_id = any(${tenantIds}) and expires_at > now()
  `;
  const blockedByTenant = new Map<string, string[]>();
  for (const row of blockedRows) {
    const list = blockedByTenant.get(row.tenantId) ?? [];
    if (list.length < MAX_BLOCKED_IPS_PER_TENANT) {
      list.push(row.ip);
      blockedByTenant.set(row.tenantId, list);
    }
  }

  return routes.map((route) => ({
    ...route,
    knownEndpoints: endpointsByTenant.get(route.tenantId) ?? [],
    blockedIps: blockedByTenant.get(route.tenantId) ?? [],
    probeWhitelist: parseProbeWhitelist(route.probeWhitelist),
  }));
}

/**
 * Called from the edge heartbeat when a DurtWall instance reports IPs that just hit a honeypot
 * (apps/durtwall's isOWASPProbe()/deception.go). Upserts with a fresh expiry so a repeat offender's
 * block keeps sliding forward instead of expiring mid-attack. `ttlSeconds` is read server-side
 * from the tenant's own configs.ip_block_ttl_seconds rather than trusted from the edge, since
 * DurtWall doesn't need to know the tenant's TTL to report a hit. Returns whether this IP was
 * NEVER seen before for this tenant (a fresh insert, not just an expiry refresh) - the caller uses
 * this to alert the tenant only the first time a given IP shows up, not on every repeat probe.
 */
export async function recordBlockedIp(tenantId: string, ip: string): Promise<boolean> {
  const client = database();
  if (!client) return false;
  const rows = await client<Array<{ isFirst: boolean }>>`
    insert into blocked_ips (tenant_id, ip, reason, expires_at)
    select ${tenantId}, ${ip}, 'honeypot',
      now() + make_interval(secs => coalesce((
        select ip_block_ttl_seconds from configs where tenant_id = ${tenantId} order by updated_at desc limit 1
      ), 86400))
    on conflict (tenant_id, ip) do update set expires_at = excluded.expires_at, reason = excluded.reason
    returning (xmax = 0) as "isFirst"
  `;
  return rows[0]?.isFirst ?? false;
}

export type PersistedBlockedIp = {
  ip: string;
  reason: string;
  expiresAt: string;
};

export async function listBlockedIps(tenantId: string): Promise<PersistedBlockedIp[]> {
  const client = database();
  if (!client) return [];
  return client<PersistedBlockedIp[]>`
    select ip, reason, expires_at as "expiresAt"
    from blocked_ips
    where tenant_id = ${tenantId} and expires_at > now()
    order by expires_at desc
  `;
}

/**
 * Records a honeytoken use and reports whether this is the FIRST time this exact honeytoken has
 * ever fired (vs a replay/repeat hit) - the caller (POST /api/v1/honeytokens/callback) uses this
 * to alert the tenant only on first use, not on every scrape/replay of the same decoy. Only a
 * sha256 of the token is stored, never the raw value, even though it's already fake.
 */
export async function recordHoneytokenEvent(token: string, tenantId: string): Promise<boolean> {
  const client = database();
  if (!client) return true;
  const tokenHash = createHash('sha256').update(token).digest('hex');
  const rows = await client<Array<{ isFirst: boolean }>>`
    insert into honeytoken_events (token_hash, tenant_id)
    values (${tokenHash}, ${tenantId})
    on conflict (token_hash) do update set last_seen_at = now(), hit_count = honeytoken_events.hit_count + 1
    returning (xmax = 0) as "isFirst"
  `;
  return rows[0]?.isFirst ?? true;
}

export type PersistedHoneypotHit = {
  method: string;
  path: string;
  status: number;
  remoteIp: string | null;
  reason: string | null;
  timestamp: string;
};

/** Honeypot/block activity for a tenant: requests that hit the decoy or were blocked by IP. */
export async function listHoneypotHits(tenantId: string, limit = 50): Promise<PersistedHoneypotHit[]> {
  const client = database();
  if (!client) return [];
  return client<PersistedHoneypotHit[]>`
    select method, path, status, remote_ip as "remoteIp", reason, created_at as "timestamp"
    from logs
    where tenant_id = ${tenantId} and (reason = 'honeypot' or reason = 'ip_blocked')
    order by created_at desc
    limit ${limit}
  `;
}

export type PersistedTenant = {
  id: string;
  name: string;
  slug: string;
  settings: Record<string, unknown>;
  country: string;
  documentType: string | null;
  documentNumber: string | null;
  legalName: string | null;
  createdAt: string;
};

const TENANT_COLUMNS = `id, name, slug, settings, country, document_type as "documentType",
      document_number as "documentNumber", legal_name as "legalName", created_at as "createdAt"`;

export async function getTenant(tenantId: string): Promise<PersistedTenant | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client.unsafe<PersistedTenant[]>(
    `select ${TENANT_COLUMNS} from tenants where id = $1 limit 1`,
    [tenantId],
  );
  return row;
}

export async function updateTenantName(tenantId: string, name: string): Promise<PersistedTenant | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client.unsafe<PersistedTenant[]>(
    `update tenants set name = $1, updated_at = now() where id = $2 returning ${TENANT_COLUMNS}`,
    [name, tenantId],
  );
  return row;
}

export async function updateTenantSettings(tenantId: string, settings: Record<string, unknown>): Promise<PersistedTenant | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client.unsafe<PersistedTenant[]>(
    `update tenants set settings = '${jsonLiteral(settings)}'::jsonb, updated_at = now() where id = $1 returning ${TENANT_COLUMNS}`,
    [tenantId],
  );
  return row;
}

export async function updateTenantCompanyData(tenantId: string, data: { legalName?: string | null; country?: string | null; documentType?: string | null }): Promise<PersistedTenant | undefined> {
  const client = database();
  if (!client) return undefined;
  const sets: string[] = ['updated_at = now()'];
  const params: unknown[] = [tenantId];
  if (data.legalName !== undefined) { sets.push('legal_name = $' + (params.length + 1)); params.push(data.legalName || null); }
  if (data.country !== undefined) { sets.push('country = $' + (params.length + 1)); params.push(data.country || 'BR'); }
  if (data.documentType !== undefined) { sets.push('document_type = $' + (params.length + 1)); params.push(data.documentType || null); }
  const [row] = await client.unsafe<PersistedTenant[]>(
    `update tenants set ${sets.join(', ')} where id = $1 returning ${TENANT_COLUMNS}`,
    params as Parameters<typeof client.unsafe>[1],
  );
  return row;
}

function slugify(name: string) {
  return name.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'tenant';
}

export async function generateUniqueTenantSlug(name: string): Promise<string> {
  const base = slugify(name);
  const client = database();
  if (!client) return base;
  let candidate = base;
  for (let suffix = 2; ; suffix += 1) {
    const [existing] = await client<{ id: string }[]>`select id from tenants where slug = ${candidate} limit 1`;
    if (!existing) return candidate;
    candidate = `${base}-${suffix}`;
  }
}

export type NewTenantInput = {
  country: string;
  documentType?: string;
  documentNumber?: string;
  legalName?: string;
  termsVersion: string;
};

export async function insertTenant(name: string, slug: string, input: NewTenantInput): Promise<PersistedTenant | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client.unsafe<PersistedTenant[]>(
    `insert into tenants (name, slug, country, document_type, document_number, legal_name, terms_accepted_at, terms_version)
     values ($1, $2, $3, $4, $5, $6, now(), $7)
     returning ${TENANT_COLUMNS}`,
    [name, slug, input.country, input.documentType ?? null, input.documentNumber ?? null, input.legalName ?? null, input.termsVersion],
  );
  return row;
}

export async function ensureUserProfile(userId: string, email: string): Promise<boolean> {
  const client = database();
  if (!client) return false;
  await client`insert into users (id, email) values (${userId}, ${email}) on conflict (id) do nothing`;
  return true;
}

export type UserMembership = {
  tenantId: string;
  name: string;
  slug: string;
  role: string;
  country: string;
};

export async function listUserMemberships(userId: string): Promise<UserMembership[] | undefined> {
  const client = database();
  if (!client) return undefined;
  return client<UserMembership[]>`
    select t.id as "tenantId", t.name, t.slug, ut.role, t.country
    from user_tenants ut
    join tenants t on t.id = ut.tenant_id
    where ut.user_id = ${userId}
    order by ut.created_at asc
  `;
}

export async function insertMembership(userId: string, tenantId: string, role: string): Promise<boolean> {
  const client = database();
  if (!client) return false;
  await client`
    insert into user_tenants (user_id, tenant_id, role) values (${userId}, ${tenantId}, ${role})
    on conflict (user_id, tenant_id) do nothing
  `;
  return true;
}

export type PersistedMember = {
  id: string;
  email: string;
  role: string;
  createdAt: string;
};

export async function listTenantMembers(tenantId: string): Promise<PersistedMember[] | undefined> {
  const client = database();
  if (!client) return undefined;
  return client<PersistedMember[]>`
    select u.id, u.email, ut.role, ut.created_at as "createdAt"
    from user_tenants ut
    join users u on u.id = ut.user_id
    where ut.tenant_id = ${tenantId}
    order by ut.created_at asc
  `;
}

export async function countTenantOwners(tenantId: string): Promise<number> {
  const client = database();
  if (!client) return 0;
  const [row] = await client<{ count: number }[]>`
    select count(*)::int as count from user_tenants where tenant_id = ${tenantId} and role = 'owner'
  `;
  return row?.count ?? 0;
}

export type MembershipMutationResult = 'updated' | 'deleted' | 'not_found' | 'last_owner';

export async function updateTenantMembershipRole(tenantId: string, userId: string, role: string): Promise<MembershipMutationResult> {
  const client = database();
  if (!client) return 'not_found';
  const [existing] = await client<{ role: string }[]>`select role from user_tenants where tenant_id = ${tenantId} and user_id = ${userId} limit 1`;
  if (!existing) return 'not_found';
  if (existing.role === 'owner' && role !== 'owner' && (await countTenantOwners(tenantId)) <= 1) return 'last_owner';
  await client`update user_tenants set role = ${role}, updated_at = now() where tenant_id = ${tenantId} and user_id = ${userId}`;
  return 'updated';
}

export async function deleteTenantMembership(tenantId: string, userId: string): Promise<MembershipMutationResult> {
  const client = database();
  if (!client) return 'not_found';
  const [existing] = await client<{ role: string }[]>`select role from user_tenants where tenant_id = ${tenantId} and user_id = ${userId} limit 1`;
  if (!existing) return 'not_found';
  if (existing.role === 'owner' && (await countTenantOwners(tenantId)) <= 1) return 'last_owner';
  await client`delete from user_tenants where tenant_id = ${tenantId} and user_id = ${userId}`;
  return 'deleted';
}

export type PersistedInvitation = {
  id: string;
  email: string;
  role: string;
  createdAt: string;
  expiresAt: string;
  acceptedAt: string | null;
};

export async function insertInvitation(tenantId: string, email: string, role: string, tokenHash: string, expiresAt: Date, invitedBy?: string): Promise<PersistedInvitation | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client<PersistedInvitation[]>`
    insert into tenant_invitations (tenant_id, email, role, token_hash, invited_by, expires_at)
    values (${tenantId}, ${email}, ${role}, ${tokenHash}, ${invitedBy ?? null}, ${expiresAt})
    returning id, email, role, created_at as "createdAt", expires_at as "expiresAt", accepted_at as "acceptedAt"
  `;
  return row;
}

export async function listInvitations(tenantId: string): Promise<PersistedInvitation[] | undefined> {
  const client = database();
  if (!client) return undefined;
  return client<PersistedInvitation[]>`
    select id, email, role, created_at as "createdAt", expires_at as "expiresAt", accepted_at as "acceptedAt"
    from tenant_invitations where tenant_id = ${tenantId} order by created_at desc
  `;
}

export async function deleteInvitation(tenantId: string, id: string): Promise<boolean> {
  const client = database();
  if (!client) return false;
  const result = await client`delete from tenant_invitations where tenant_id = ${tenantId} and id = ${id}`;
  return result.count > 0;
}

export type InvitationByToken = {
  id: string;
  tenantId: string;
  tenantName: string;
  email: string;
  role: string;
  expiresAt: string;
  acceptedAt: string | null;
};

/** Unscoped by tenant - whoever is accepting an invitation doesn't know the tenant id up front, only the token. */
export async function findInvitationByToken(tokenHash: string): Promise<InvitationByToken | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client<InvitationByToken[]>`
    select i.id, i.tenant_id as "tenantId", t.name as "tenantName", i.email, i.role,
      i.expires_at as "expiresAt", i.accepted_at as "acceptedAt"
    from tenant_invitations i
    join tenants t on t.id = i.tenant_id
    where i.token_hash = ${tokenHash}
    limit 1
  `;
  return row;
}

export async function markInvitationAccepted(id: string): Promise<boolean> {
  const client = database();
  if (!client) return false;
  await client`update tenant_invitations set accepted_at = now(), updated_at = now() where id = ${id}`;
  return true;
}

export type PersistedCloudAccount = {
  id: string;
  provider: string;
  accountId: string;
  displayName: string;
  regions: string[];
  enabled: boolean;
  status: string;
  lastCheckedAt: string | null;
  lastError: string | null;
  lastScanAt: string | null;
  createdAt: string;
};

const CLOUD_ACCOUNT_COLUMNS = `id, provider, account_id as "accountId", display_name as "displayName", regions, enabled,
      status, last_checked_at as "lastCheckedAt", last_error as "lastError",
      last_scan_at as "lastScanAt", created_at as "createdAt"`;

export async function listCloudAccounts(tenantId: string): Promise<PersistedCloudAccount[] | undefined> {
  const client = database();
  if (!client) return undefined;
  return client.unsafe<PersistedCloudAccount[]>(
    `select ${CLOUD_ACCOUNT_COLUMNS} from cloud_accounts where tenant_id = $1 order by created_at asc`,
    [tenantId],
  );
}

export async function insertCloudAccount(tenantId: string, input: { provider: string; accountId: string; displayName: string; regions: string[]; credentialRef: string }): Promise<PersistedCloudAccount | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client.unsafe<PersistedCloudAccount[]>(
    `insert into cloud_accounts (tenant_id, provider, account_id, display_name, credential_ref, regions)
     values ($1, $2, $3, $4, $5, '${jsonLiteral(input.regions)}'::jsonb)
     returning ${CLOUD_ACCOUNT_COLUMNS}`,
    [tenantId, input.provider, input.accountId, input.displayName, input.credentialRef],
  );
  return row;
}

export async function updateCloudAccount(tenantId: string, id: string, input: { displayName: string; regions: string[]; enabled: boolean; credentialRef?: string }): Promise<PersistedCloudAccount | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = input.credentialRef
    ? await client.unsafe<PersistedCloudAccount[]>(
        `update cloud_accounts set display_name = $1, regions = '${jsonLiteral(input.regions)}'::jsonb, enabled = $2, credential_ref = $3, updated_at = now()
         where tenant_id = $4 and id = $5
         returning ${CLOUD_ACCOUNT_COLUMNS}`,
        [input.displayName, input.enabled, input.credentialRef, tenantId, id],
      )
    : await client.unsafe<PersistedCloudAccount[]>(
        `update cloud_accounts set display_name = $1, regions = '${jsonLiteral(input.regions)}'::jsonb, enabled = $2, updated_at = now()
         where tenant_id = $3 and id = $4
         returning ${CLOUD_ACCOUNT_COLUMNS}`,
        [input.displayName, input.enabled, tenantId, id],
      );
  return row;
}

export async function deleteCloudAccount(tenantId: string, id: string): Promise<boolean> {
  const client = database();
  if (!client) return false;
  const result = await client`delete from cloud_accounts where tenant_id = ${tenantId} and id = ${id}`;
  return result.count > 0;
}

export type CloudAccountCredential = { provider: string; accountId: string; credentialRef: string };

export async function getCloudAccountCredential(tenantId: string, id: string): Promise<CloudAccountCredential | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client<CloudAccountCredential[]>`
    select provider, account_id as "accountId", credential_ref as "credentialRef"
    from cloud_accounts where tenant_id = ${tenantId} and id = ${id}
  `;
  return row;
}

export async function updateCloudAccountHealth(tenantId: string, id: string, health: { status: 'healthy' | 'error'; lastError?: string }): Promise<boolean> {
  const client = database();
  if (!client) return false;
  const result = await client`
    update cloud_accounts set status = ${health.status}, last_checked_at = now(), last_error = ${health.lastError ?? null}, updated_at = now()
    where tenant_id = ${tenantId} and id = ${id}
  `;
  return result.count > 0;
}

export type PersistedIdentityProvider = {
  id: string;
  kind: string;
  displayName: string;
  baseUrl: string | null;
  realmOrTenant: string | null;
  region: string | null;
  clientId: string | null;
  enabled: boolean;
  status: string;
  lastCheckedAt: string | null;
  lastError: string | null;
  lastSyncAt: string | null;
  createdAt: string;
};

const IDENTITY_PROVIDER_COLUMNS = `id, kind, display_name as "displayName", base_url as "baseUrl", realm_or_tenant as "realmOrTenant",
      region, client_id as "clientId", enabled, status, last_checked_at as "lastCheckedAt", last_error as "lastError",
      last_sync_at as "lastSyncAt", created_at as "createdAt"`;

export async function listIdentityProviders(tenantId: string): Promise<PersistedIdentityProvider[] | undefined> {
  const client = database();
  if (!client) return undefined;
  return client.unsafe<PersistedIdentityProvider[]>(
    `select ${IDENTITY_PROVIDER_COLUMNS} from identity_providers where tenant_id = $1 order by created_at asc`,
    [tenantId],
  );
}

export async function insertIdentityProvider(tenantId: string, input: { kind: string; displayName: string; baseUrl?: string; realmOrTenant?: string; region?: string; clientId?: string; credentialRef: string }): Promise<PersistedIdentityProvider | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client.unsafe<PersistedIdentityProvider[]>(
    `insert into identity_providers (tenant_id, kind, display_name, base_url, realm_or_tenant, region, client_id, credential_ref)
     values ($1, $2, $3, $4, $5, $6, $7, $8)
     returning ${IDENTITY_PROVIDER_COLUMNS}`,
    [tenantId, input.kind, input.displayName, input.baseUrl ?? null, input.realmOrTenant ?? null, input.region ?? null, input.clientId ?? null, input.credentialRef],
  );
  return row;
}

export async function updateIdentityProvider(tenantId: string, id: string, input: { displayName: string; baseUrl?: string; realmOrTenant?: string; region?: string; clientId?: string; enabled: boolean; credentialRef?: string }): Promise<PersistedIdentityProvider | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = input.credentialRef
    ? await client<PersistedIdentityProvider[]>`
        update identity_providers set display_name = ${input.displayName}, base_url = ${input.baseUrl ?? null},
          realm_or_tenant = ${input.realmOrTenant ?? null}, region = ${input.region ?? null}, client_id = ${input.clientId ?? null},
          enabled = ${input.enabled}, credential_ref = ${input.credentialRef}, updated_at = now()
        where tenant_id = ${tenantId} and id = ${id}
        returning id, kind, display_name as "displayName", base_url as "baseUrl", realm_or_tenant as "realmOrTenant",
          region, client_id as "clientId", enabled, last_sync_at as "lastSyncAt", created_at as "createdAt"
      `
    : await client<PersistedIdentityProvider[]>`
        update identity_providers set display_name = ${input.displayName}, base_url = ${input.baseUrl ?? null},
          realm_or_tenant = ${input.realmOrTenant ?? null}, region = ${input.region ?? null}, client_id = ${input.clientId ?? null},
          enabled = ${input.enabled}, updated_at = now()
        where tenant_id = ${tenantId} and id = ${id}
        returning id, kind, display_name as "displayName", base_url as "baseUrl", realm_or_tenant as "realmOrTenant",
          region, client_id as "clientId", enabled, last_sync_at as "lastSyncAt", created_at as "createdAt"
      `;
  return row;
}

export async function deleteIdentityProvider(tenantId: string, id: string): Promise<boolean> {
  const client = database();
  if (!client) return false;
  const result = await client`delete from identity_providers where tenant_id = ${tenantId} and id = ${id}`;
  return result.count > 0;
}

export type IdentityProviderCredential = {
  kind: string;
  baseUrl: string | null;
  realmOrTenant: string | null;
  region: string | null;
  clientId: string | null;
  credentialRef: string;
};

export async function getIdentityProviderCredential(tenantId: string, id: string): Promise<IdentityProviderCredential | undefined> {
  const client = database();
  if (!client) return undefined;
  const [row] = await client<IdentityProviderCredential[]>`
    select kind, base_url as "baseUrl", realm_or_tenant as "realmOrTenant", region, client_id as "clientId", credential_ref as "credentialRef"
    from identity_providers where tenant_id = ${tenantId} and id = ${id}
  `;
  return row;
}

export async function updateIdentityProviderHealth(tenantId: string, id: string, health: { status: 'healthy' | 'error'; lastError?: string }): Promise<boolean> {
  const client = database();
  if (!client) return false;
  const result = await client`
    update identity_providers set status = ${health.status}, last_checked_at = now(), last_error = ${health.lastError ?? null}, updated_at = now()
    where tenant_id = ${tenantId} and id = ${id}
  `;
  return result.count > 0;
}

export type WorkerHeartbeat = {
  service: string;
  status: string;
  detail: Record<string, unknown>;
  lastError: string | null;
  updatedAt: string;
};

export async function upsertWorkerHeartbeat(service: string, heartbeat: { status: 'healthy' | 'unhealthy'; detail?: Record<string, unknown>; lastError?: string }): Promise<void> {
  const client = database();
  if (!client) return;
  await client`
    insert into worker_heartbeats (service, status, detail, last_error, updated_at)
    values (${service}, ${heartbeat.status}, ${JSON.stringify(heartbeat.detail ?? {})}::jsonb, ${heartbeat.lastError ?? null}, now())
    on conflict (service) do update set
      status = excluded.status,
      detail = excluded.detail,
      last_error = excluded.last_error,
      updated_at = now()
  `;
}

export async function listWorkerHeartbeats(): Promise<WorkerHeartbeat[]> {
  const client = database();
  if (!client) return [];
  return client<WorkerHeartbeat[]>`
    select service, status, detail, last_error as "lastError", updated_at as "updatedAt" from worker_heartbeats
  `;
}

/**
 * Tenant-scoped upsert used by the fleet log-ingestion path (apps/durtwall serves many tenants at
 * once, so the global in-memory aggregation in discovery.ts - which predates multi-tenancy and is
 * left as-is for the single-tenant/no-DB fallback path - can't be used here without leaking counts
 * across tenants).
 *
 * Classification (documented vs shadow) is a combination of two signals:
 *   1. OpenAPI contract (if the tenant uploaded one, via discovery.ts's isDocumentedForTenant) -
 *      the strongest signal, since it reflects the team's own contract.
 *   2. Usage inference - if an endpoint is hit often enough (>= MIN_OBSERVED_COUNT), it is
 *      clearly part of the real application's traffic, so it's treated as documented even
 *      without a contract. Low-traffic endpoints without a contract stay shadow. The contract
 *      wins when present (a frequently-hit undocumented endpoint with a contract is still
 *      shadow - that's the point of the contract).
 */
const MIN_OBSERVED_COUNT = 3;

export async function recordObservedEndpoint(tenantId: string, method: string, path: string, statusCode: number, responseShape?: Record<string, string>, contentType?: string, securityHeaders?: { present: string[]; missing: string[] }) {
  const client = database();
  if (!client || !tenantId) return false;
  const [existing] = await client<{ id: string; statusCodes: Record<string, number>; count: number }[]>`
    select id, status_codes as "statusCodes", count from endpoints where tenant_id = ${tenantId} and method = ${method} and path = ${path} limit 1
  `;
  const nextCount = (existing?.count ?? 0) + 1;
  const hasContract = hasOpenApiForTenant(tenantId);
  const documented = hasContract ? isDocumentedForTenant(tenantId, method, path) : nextCount >= MIN_OBSERVED_COUNT;
  const shadow = !documented;
  if (existing) {
    const statusCodes = { ...existing.statusCodes, [String(statusCode)]: (existing.statusCodes[String(statusCode)] ?? 0) + 1 };
    // Update shape/headers only when the caller provides new data (avoid overwriting a rich shape
    // with a nil one from a request that didn't carry it - e.g. the non-fleet legacy path).
    const shapeUpdates = responseShape ? `, response_shape = '${jsonLiteral(responseShape)}'::jsonb` : '';
    const ctUpdates = contentType ? `, response_content_type = '${contentType.replace(/'/g, "''")}'` : '';
    const shUpdates = securityHeaders ? `, security_headers = '${jsonLiteral(securityHeaders)}'::jsonb` : '';
    await client.unsafe(
      `update endpoints set count = $1, status_codes = '${jsonLiteral(statusCodes)}'::jsonb, documented = $2, shadow = $3${shapeUpdates}${ctUpdates}${shUpdates}, updated_at = now() where id = $4`,
      [nextCount, documented, shadow, existing.id],
    );
  } else {
    await client.unsafe(
      `insert into endpoints (tenant_id, method, path, count, status_codes, documented, shadow, response_shape, response_content_type, security_headers) values ($1, $2, $3, $4, '${jsonLiteral({ [String(statusCode)]: 1 })}'::jsonb, $5, $6, '${jsonLiteral(responseShape ?? {})}'::jsonb, $7, '${jsonLiteral(securityHeaders ?? null)}'::jsonb)`,
      [tenantId, method, path, nextCount, documented, shadow, contentType ?? null],
    );
  }
  return true;
}