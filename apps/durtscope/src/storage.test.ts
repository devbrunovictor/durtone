import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import postgres from 'postgres';
import {
  listDueIdentityProviders,
  touchIdentityProviderSync,
  updateIdentityProviderHealth,
  upsertIdentities,
  upsertWorkerHeartbeat,
  upsertIdentityCredentials,
  closeStorage,
  type DueIdentityProvider,
} from './storage';

// Suíte de integração contra o Postgres local do docker-compose.yml
// (durtone-postgres-dev em localhost:55432, user/pass postgres/durtone_dev_password).
//
// SKIP: os testes de storage precisam de um Postgres REAL (são a única lógica do worker além da
// orquestração em index.ts). Sem banco disponível (CI sem service container, Docker parado) eles
// são pulados com o motivo explícito abaixo - nunca silenciosamente.
const LOCAL_DATABASE_URL = process.env.DURTDURTEST_DATABASE_URL ?? 'postgresql://postgres:durtone_dev_password@localhost:55432/durtone';

let sql: ReturnType<typeof postgres> | undefined;
let dbAvailable = false;

// Tenant/provider idênticos a nenhum outro: cada run cria os seus e limpa no afterAll.
const tenantId = crypto.randomUUID();
const providerId = crypto.randomUUID();

function makeDueRow(overrides: Partial<DueIdentityProvider> = {}): DueIdentityProvider {
  return {
    id: providerId,
    tenantId,
    kind: 'keycloak',
    displayName: 'KC de teste',
    baseUrl: 'https://kc.example.com',
    realmOrTenant: 'master',
    region: null,
    clientId: 'durtscope-test',
    credentialRef: 'stub',
    ...overrides,
  };
}

beforeAll(async () => {
  try {
    process.env.DATABASE_URL = LOCAL_DATABASE_URL; // storage.ts usa o env próprio
    sql = postgres(LOCAL_DATABASE_URL, { max: 2, connect_timeout: 3 });
    await sql`select 1`;
    // Cenário: tenant + provider habilitado e nunca sincronizado → deve vir no "due" list.
    await sql`
      insert into tenants (id, name, slug)
      values (${tenantId}, 'Tenant durtscope-test', ${'durtscope-test-' + tenantId.slice(0, 8)})
    `;
    await sql`
      insert into identity_providers (id, tenant_id, kind, display_name, base_url, realm_or_tenant, client_id, credential_ref, enabled)
      values (${providerId}, ${tenantId}, 'keycloak', 'KC de teste', 'https://kc.example.com', 'master', 'durtscope-test', 'stub', true)
    `;
    dbAvailable = true;
  } catch (error) {
    console.log(`SKIP: Postgres local indisponível (${error instanceof Error ? error.message : String(error)}) - testes de storage do DurtScope pulados. Suba com: bun run db:up`);
    if (sql) {
      await sql.end({ timeout: 1 });
      sql = undefined;
    }
  }
});

afterAll(async () => {
  if (sql && dbAvailable) {
    await sql`delete from tenants where id = ${tenantId}`; // cascata: provider, identities, credentials
    await sql`delete from worker_heartbeats where service = 'durtscope-test'`;
  }
  if (sql) await sql.end({ timeout: 1 });
  sql = undefined;
  await closeStorage();
});

describe('durtscope storage (integração, Postgres local)', () => {
  it('reconhece provider habilitado e nunca sincronizado como due', async () => {
    if (!dbAvailable) return; // SKIP documentado no beforeAll
    const due = await listDueIdentityProviders(5 * 60 * 1000);
    const ours = due.find((row) => row.id === providerId);
    expect(ours).toBeDefined();
    expect(ours!.kind).toBe('keycloak');
    expect(ours!.tenantId).toBe(tenantId);
  });

  it('provider recém-sincronizado sai da lista de due', async () => {
    if (!dbAvailable) return;
    await touchIdentityProviderSync(providerId);
    const due = await listDueIdentityProviders(5 * 60 * 1000);
    expect(due.find((row) => row.id === providerId)).toBeUndefined();
  });

  it('upsertIdentities insere e atualiza por (provider_id, external_id)', async () => {
    if (!dbAvailable) return;
    const base = {
      externalId: 'user-1',
      name: 'Maria Souza',
      kind: 'user',
      status: 'active',
      permissions: ['view-users'],
      ipAddresses: ['10.0.0.1'],
      riskScore: 25,
      lastSeenAt: new Date().toISOString(),
    };
    await upsertIdentities(tenantId, providerId, [base]);
    await upsertIdentities(tenantId, providerId, [{ ...base, name: 'Maria S.', riskScore: 80 }]);

    const [row] = await sql!`select name, risk_score as "riskScore" from identities where provider_id = ${providerId} and external_id = 'user-1'`;
    expect(row).toBeDefined();
    expect(row!.name).toBe('Maria S.');
    expect(row!.riskScore).toBe(80);

    const count = await sql!`select count(*)::int as n from identities where provider_id = ${providerId}`;
    expect(count[0]!.n).toBe(1); // upsert, não insert duplicado
  });

  it('upsertIdentityCredentials atualiza status por conflito (identity_id, external_id)', async () => {
    if (!dbAvailable) return;
    const [identity] = await sql!`select id from identities where provider_id = ${providerId} and external_id = 'user-1'`;
    await upsertIdentityCredentials(tenantId, identity!.id, [
      { externalId: 'tok-1', kind: 'oauth_token', status: 'active', createdExternallyAt: new Date().toISOString() },
      { externalId: 'tok-1', kind: 'oauth_token', status: 'revoked', createdExternallyAt: new Date().toISOString() },
    ]);
    const [cred] = await sql!`select status from identity_credentials where identity_id = ${identity!.id} and external_id = 'tok-1'`;
    expect(cred!.status).toBe('revoked');
  });

  it('updateIdentityProviderHealth grava status e lastError', async () => {
    if (!dbAvailable) return;
    await updateIdentityProviderHealth(providerId, { status: 'error', lastError: 'boom' });
    const [row] = await sql!`select status, last_error as "lastError" from identity_providers where id = ${providerId}`;
    expect(row!.status).toBe('error');
    expect(row!.lastError).toBe('boom');
  });

  it('upsertWorkerHeartbeat faz upsert por service', async () => {
    if (!dbAvailable) return;
    await upsertWorkerHeartbeat('durtscope-test', { status: 'healthy', detail: { providersSynced: 0, providersFailed: 0 } });
    await upsertWorkerHeartbeat('durtscope-test', { status: 'unhealthy', detail: { providersSynced: 1, providersFailed: 1 } });
    const [row] = await sql!`select status, detail from worker_heartbeats where service = 'durtscope-test'`;
    expect(row!.status).toBe('unhealthy');
    // postgres.js pode devolver jsonb já parseado ou como string, dependendo da versão/oid — normaliza.
    const detail = typeof row!.detail === 'string' ? JSON.parse(row!.detail) : row!.detail;
    expect(detail).toEqual({ providersSynced: 1, providersFailed: 1 });
    const [count] = await sql!`select count(*)::int as n from worker_heartbeats where service = 'durtscope-test'`;
    expect(count!.n).toBe(1);
  });
});
