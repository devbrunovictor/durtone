import { relations } from 'drizzle-orm';
import {
  boolean,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

const timestamps = {
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
};

export const tenants = pgTable('tenants', {
  id: uuid('id').defaultRandom().primaryKey(),
  name: varchar('name', { length: 160 }).notNull(),
  slug: varchar('slug', { length: 160 }).notNull().unique(),
  settings: jsonb('settings').$type<Record<string, unknown>>().default({}).notNull(),
  // Dado minimo pra identificar o cliente (LGPD) - documentType/documentNumber ficam null pra
  // conta internacional (CNPJ/CPF nao existe fora do Brasil). legalName e' a razao social (CNPJ)
  // ou nome completo (CPF); pode ser null pra internacional, onde `name` ja basta.
  country: varchar('country', { length: 2 }).default('BR').notNull(),
  documentType: varchar('document_type', { length: 4 }),
  documentNumber: varchar('document_number', { length: 32 }),
  legalName: varchar('legal_name', { length: 200 }),
  termsAcceptedAt: timestamp('terms_accepted_at', { withTimezone: true }),
  termsVersion: varchar('terms_version', { length: 16 }),
  ...timestamps,
});

export const users = pgTable('users', {
  id: uuid('id').primaryKey(),
  email: varchar('email', { length: 320 }).notNull(),
  ...timestamps,
});

export const userTenants = pgTable('user_tenants', {
  userId: uuid('user_id').references(() => users.id, { onDelete: 'cascade' }).notNull(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  role: varchar('role', { length: 24 }).default('member').notNull(),
  ...timestamps,
}, (table) => ({
  pk: primaryKey({ columns: [table.userId, table.tenantId] }),
}));

export const configs = pgTable('configs', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  upstream: text('upstream').notNull(),
  port: integer('port').default(8080).notNull(),
  mode: varchar('mode', { length: 16 }).default('monitor').notNull(),
  customRules: text('custom_rules'),
  customRulesError: text('custom_rules_error'),
  alertWebhookUrl: text('alert_webhook_url'),
  settings: jsonb('settings').$type<Record<string, unknown>>().default({}).notNull(),
  // Colunas de primeira classe (nao `settings`) porque `PUT /api/v1/config` nao repassa
  // `settings` hoje e `configs` e' insert-only (sem upsert) - guardar aqui nesses campos
  // dedicados evita depender de um caminho que hoje e' efetivamente perdido a cada save.
  honeypotMode: varchar('honeypot_mode', { length: 16 }).default('dynamic').notNull(),
  honeypotStaticTemplate: jsonb('honeypot_static_template').$type<{ status: number; body: string } | null>(),
  ipBlockTtlSeconds: integer('ip_block_ttl_seconds').default(86400).notNull(),
  // Escape hatch pro tenant liberar um path legitimo que bateria num marcador do isOWASPProbe
  // (ex.: um /admin de verdade da aplicacao dele) - uma entrada por linha, aceita "*" no final
  // como prefixo (ver apps/durtwall's matchesAnyPathPattern). Nunca sobrescreve os marcadores
  // padrao, so' isenta esses paths especificos deles.
  probeWhitelist: text('probe_whitelist'),
  ...timestamps,
});

export const logs = pgTable('logs', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  method: varchar('method', { length: 16 }).notNull(),
  path: text('path').notNull(),
  status: integer('status').notNull(),
  remoteIp: varchar('remote_ip', { length: 64 }),
  blocked: boolean('blocked').default(false).notNull(),
  reason: varchar('reason', { length: 120 }),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => ({
  tenantCreatedIdx: index('logs_tenant_created_idx').on(table.tenantId, table.createdAt),
}));

export const endpoints = pgTable('endpoints', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  method: varchar('method', { length: 16 }).notNull(),
  path: text('path').notNull(),
  count: integer('count').default(0).notNull(),
  statusCodes: jsonb('status_codes').$type<Record<string, number>>().default({}).notNull(),
  documented: boolean('documented').default(false).notNull(),
  shadow: boolean('shadow').default(true).notNull(),
  // Nomes de campo + tipo observados numa resposta real desse endpoint (ex.:
  // {"id":"string","email":"string"}), usado pelo honeypot dinamico do DurtWall pra fabricar
  // respostas falsas com o mesmo formato do endpoint real, sem nunca proxyar pro upstream.
  responseShape: jsonb('response_shape').$type<Record<string, string>>().default({}).notNull(),
  // Content-Type real da resposta desse endpoint (ex.: "application/json"), capturado pelo
  // DurtWall no caminho normal do proxy - o honeypot usa o mesmo Content-Type da resposta real.
  responseContentType: text('response_content_type'),
  // Security headers presentes/ausentes na resposta real ({"present":[...],"missing":[...]}),
  // capturados pelo DurtWall - permite ao DurtShield mostrar gaps de hardening por endpoint.
  securityHeaders: jsonb('security_headers').$type<{ present: string[]; missing: string[] } | null>(),
  ...timestamps,
}, (table) => ({
  tenantMethodPathUnique: uniqueIndex('endpoints_tenant_method_path_unique').on(table.tenantId, table.method, table.path),
}));

// IPs marcados como malignos por terem caido num honeypot (deception.go/isScanner no DurtWall).
// TTL configuravel por tenant (configs.ipBlockTtlSeconds) - expira sozinho, sem cron: leituras
// filtram `expiresAt > now()`, mesmo padrao que `domains where status='active'` ja usa.
export const blockedIps = pgTable('blocked_ips', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  ip: varchar('ip', { length: 64 }).notNull(),
  reason: varchar('reason', { length: 64 }).default('honeypot').notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => ({
  tenantIpUnique: uniqueIndex('blocked_ips_tenant_ip_unique').on(table.tenantId, table.ip),
}));

// Fonte de verdade persistente pra distinguir a primeira vez que um honeytoken e' usado (dispara
// alerta) de replays subsequentes (so' atualiza o contador) - o array em memoria de
// apps/api/src/honeytokens.ts nao sobrevive a um redeploy da control plane. tokenHash e' um
// sha256 do valor do honeytoken, nunca o valor cru (mesmo sendo falso, evita guardar algo com
// forma de credencial em texto claro).
export const honeytokenEvents = pgTable('honeytoken_events', {
  tokenHash: varchar('token_hash', { length: 64 }).primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).defaultNow().notNull(),
  lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).defaultNow().notNull(),
  hitCount: integer('hit_count').default(1).notNull(),
});

export const alerts = pgTable('alerts', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  type: varchar('type', { length: 64 }).notNull(),
  severity: varchar('severity', { length: 16 }).notNull(),
  payload: jsonb('payload').$type<Record<string, unknown>>().default({}).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => ({
  tenantCreatedIdx: index('alerts_tenant_created_idx').on(table.tenantId, table.createdAt),
}));

export const scans = pgTable('scans', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  provider: varchar('provider', { length: 32 }).notNull(),
  accountId: varchar('account_id', { length: 160 }).notNull(),
  status: varchar('status', { length: 24 }).notNull(),
  findings: jsonb('findings').$type<Record<string, unknown>>().default({}).notNull(),
  baselineHash: varchar('baseline_hash', { length: 128 }),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const drifts = pgTable('drifts', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  scanId: uuid('scan_id').references(() => scans.id, { onDelete: 'cascade' }).notNull(),
  resource: varchar('resource', { length: 255 }).notNull(),
  before: jsonb('before').$type<Record<string, unknown>>().default({}).notNull(),
  after: jsonb('after').$type<Record<string, unknown>>().default({}).notNull(),
  resolved: boolean('resolved').default(false).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const cloudAccounts = pgTable('cloud_accounts', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  provider: varchar('provider', { length: 32 }).notNull(),
  accountId: varchar('account_id', { length: 160 }).notNull(),
  displayName: varchar('display_name', { length: 160 }).notNull(),
  credentialRef: text('credential_ref').notNull(),
  regions: jsonb('regions').$type<string[]>().default([]).notNull(),
  enabled: boolean('enabled').default(true).notNull(),
  status: varchar('status', { length: 16 }).default('unknown').notNull(),
  lastCheckedAt: timestamp('last_checked_at', { withTimezone: true }),
  lastError: text('last_error'),
  lastScanAt: timestamp('last_scan_at', { withTimezone: true }),
  ...timestamps,
}, (table) => ({
  tenantProviderAccountUnique: uniqueIndex('cloud_accounts_tenant_provider_account_unique').on(table.tenantId, table.provider, table.accountId),
}));

export const identityProviders = pgTable('identity_providers', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  kind: varchar('kind', { length: 32 }).notNull(),
  displayName: varchar('display_name', { length: 160 }).notNull(),
  baseUrl: text('base_url'),
  realmOrTenant: varchar('realm_or_tenant', { length: 160 }),
  region: varchar('region', { length: 64 }),
  clientId: varchar('client_id', { length: 320 }),
  credentialRef: text('credential_ref').notNull(),
  enabled: boolean('enabled').default(true).notNull(),
  status: varchar('status', { length: 16 }).default('unknown').notNull(),
  lastCheckedAt: timestamp('last_checked_at', { withTimezone: true }),
  lastError: text('last_error'),
  lastSyncAt: timestamp('last_sync_at', { withTimezone: true }),
  ...timestamps,
});

export const workerHeartbeats = pgTable('worker_heartbeats', {
  service: varchar('service', { length: 32 }).primaryKey(),
  status: varchar('status', { length: 16 }).notNull(),
  detail: jsonb('detail').$type<Record<string, unknown>>().default({}).notNull(),
  lastError: text('last_error'),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

export const identities = pgTable('identities', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  providerId: uuid('provider_id').references(() => identityProviders.id, { onDelete: 'cascade' }).notNull(),
  externalId: varchar('external_id', { length: 255 }).notNull(),
  name: varchar('name', { length: 255 }).notNull(),
  kind: varchar('kind', { length: 24 }).notNull(),
  status: varchar('status', { length: 16 }).notNull(),
  permissions: jsonb('permissions').$type<string[]>().default([]).notNull(),
  ipAddresses: jsonb('ip_addresses').$type<string[]>().default([]).notNull(),
  riskScore: integer('risk_score').default(0).notNull(),
  lastSeenAt: timestamp('last_seen_at', { withTimezone: true }),
  ...timestamps,
}, (table) => ({
  providerExternalIdUnique: uniqueIndex('identities_provider_external_id_unique').on(table.providerId, table.externalId),
}));

// A credential belonging to one identity, as its own row instead of a status string folded into
// identities.permissions - e.g. one AWS IAM access key. Lets the same identity (a service account)
// hold several credentials with their own age/status, which permissions[] couldn't represent.
export const identityCredentials = pgTable('identity_credentials', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  identityId: uuid('identity_id').references(() => identities.id, { onDelete: 'cascade' }).notNull(),
  kind: varchar('kind', { length: 24 }).notNull(),
  externalId: varchar('external_id', { length: 255 }).notNull(),
  status: varchar('status', { length: 24 }).notNull(),
  createdExternallyAt: timestamp('created_externally_at', { withTimezone: true }),
  ...timestamps,
}, (table) => ({
  identityExternalIdUnique: uniqueIndex('identity_credentials_identity_external_id_unique').on(table.identityId, table.externalId),
}));

// One row per tenant, tracking whatever plan/status the payment provider (AbacatePay by default -
// see packages/payments) reports for it. `provider`/`providerSubscriptionId` keep this swappable
// to a different provider later without a schema change.
export const subscriptions = pgTable('subscriptions', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull().unique(),
  plan: varchar('plan', { length: 32 }).notNull(),
  status: varchar('status', { length: 16 }).default('none').notNull(),
  provider: varchar('provider', { length: 32 }).default('abacatepay').notNull(),
  providerCustomerId: varchar('provider_customer_id', { length: 160 }),
  providerSubscriptionId: varchar('provider_subscription_id', { length: 160 }),
  currentPeriodEnd: timestamp('current_period_end', { withTimezone: true }),
  ...timestamps,
});

export const payments = pgTable('payments', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  provider: varchar('provider', { length: 32 }).notNull(),
  providerChargeId: varchar('provider_charge_id', { length: 160 }).notNull(),
  amountCents: integer('amount_cents').notNull(),
  currency: varchar('currency', { length: 8 }).default('BRL').notNull(),
  status: varchar('status', { length: 24 }).notNull(),
  method: varchar('method', { length: 16 }),
  paidAt: timestamp('paid_at', { withTimezone: true }),
  ...timestamps,
}, (table) => ({
  providerChargeUnique: uniqueIndex('payments_provider_charge_unique').on(table.provider, table.providerChargeId),
}));

export const tenantInvitations = pgTable('tenant_invitations', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  email: varchar('email', { length: 320 }).notNull(),
  role: varchar('role', { length: 24 }).default('member').notNull(),
  tokenHash: text('token_hash').notNull().unique(),
  invitedBy: uuid('invited_by').references(() => users.id, { onDelete: 'set null' }),
  acceptedAt: timestamp('accepted_at', { withTimezone: true }),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  ...timestamps,
});

export const auditLogs = pgTable('audit_logs', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  actorType: varchar('actor_type', { length: 16 }).notNull(),
  actorId: varchar('actor_id', { length: 160 }).notNull(),
  action: varchar('action', { length: 120 }).notNull(),
  targetType: varchar('target_type', { length: 64 }),
  targetId: varchar('target_id', { length: 160 }),
  metadata: jsonb('metadata').$type<Record<string, unknown>>().default({}).notNull(),
  previousHash: varchar('previous_hash', { length: 64 }),
  hash: varchar('hash', { length: 64 }).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const domains = pgTable('domains', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }).notNull(),
  hostname: varchar('hostname', { length: 255 }).notNull().unique(),
  status: varchar('status', { length: 24 }).default('pending_dns').notNull(),
  certificateStatus: text('certificate_status'),
  errorMessage: text('error_message'),
  ...timestamps,
});

export const tenantRelations = relations(tenants, ({ many, one }) => ({
  userTenants: many(userTenants),
  configs: many(configs),
  logs: many(logs),
  endpoints: many(endpoints),
  alerts: many(alerts),
  scans: many(scans),
  drifts: many(drifts),
  cloudAccounts: many(cloudAccounts),
  identityProviders: many(identityProviders),
  identities: many(identities),
  identityCredentials: many(identityCredentials),
  tenantInvitations: many(tenantInvitations),
  auditLogs: many(auditLogs),
  domains: many(domains),
  subscription: one(subscriptions, { fields: [tenants.id], references: [subscriptions.tenantId] }),
  payments: many(payments),
  blockedIps: many(blockedIps),
  honeytokenEvents: many(honeytokenEvents),
}));

export const subscriptionRelations = relations(subscriptions, ({ one }) => ({
  tenant: one(tenants, { fields: [subscriptions.tenantId], references: [tenants.id] }),
}));

export const paymentRelations = relations(payments, ({ one }) => ({
  tenant: one(tenants, { fields: [payments.tenantId], references: [tenants.id] }),
}));

export const domainRelations = relations(domains, ({ one }) => ({
  tenant: one(tenants, { fields: [domains.tenantId], references: [tenants.id] }),
}));

export const blockedIpRelations = relations(blockedIps, ({ one }) => ({
  tenant: one(tenants, { fields: [blockedIps.tenantId], references: [tenants.id] }),
}));

export const honeytokenEventRelations = relations(honeytokenEvents, ({ one }) => ({
  tenant: one(tenants, { fields: [honeytokenEvents.tenantId], references: [tenants.id] }),
}));

export const userRelations = relations(users, ({ many }) => ({
  userTenants: many(userTenants),
}));

export const userTenantRelations = relations(userTenants, ({ one }) => ({
  user: one(users, { fields: [userTenants.userId], references: [users.id] }),
  tenant: one(tenants, { fields: [userTenants.tenantId], references: [tenants.id] }),
}));

export const configRelations = relations(configs, ({ one }) => ({
  tenant: one(tenants, { fields: [configs.tenantId], references: [tenants.id] }),
}));

export const cloudAccountRelations = relations(cloudAccounts, ({ one }) => ({
  tenant: one(tenants, { fields: [cloudAccounts.tenantId], references: [tenants.id] }),
}));

export const identityProviderRelations = relations(identityProviders, ({ one, many }) => ({
  tenant: one(tenants, { fields: [identityProviders.tenantId], references: [tenants.id] }),
  identities: many(identities),
}));

export const identityRelations = relations(identities, ({ one, many }) => ({
  tenant: one(tenants, { fields: [identities.tenantId], references: [tenants.id] }),
  provider: one(identityProviders, { fields: [identities.providerId], references: [identityProviders.id] }),
  credentials: many(identityCredentials),
}));

export const identityCredentialRelations = relations(identityCredentials, ({ one }) => ({
  tenant: one(tenants, { fields: [identityCredentials.tenantId], references: [tenants.id] }),
  identity: one(identities, { fields: [identityCredentials.identityId], references: [identities.id] }),
}));

export const tenantInvitationRelations = relations(tenantInvitations, ({ one }) => ({
  tenant: one(tenants, { fields: [tenantInvitations.tenantId], references: [tenants.id] }),
  invitedByUser: one(users, { fields: [tenantInvitations.invitedBy], references: [users.id] }),
}));

export const auditLogRelations = relations(auditLogs, ({ one }) => ({
  tenant: one(tenants, { fields: [auditLogs.tenantId], references: [tenants.id] }),
}));