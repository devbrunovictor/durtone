import { decryptSecret } from '@durtone/crypto';
import { buildIdentityProviderConfig, buildIdentityRisk, collectProviderIdentities } from '@durtone/identity-providers';
import { listDueIdentityProviders, touchIdentityProviderSync, updateIdentityProviderHealth, upsertIdentities, upsertWorkerHeartbeat, type DueIdentityProvider } from './storage';

const DEFAULT_INTERVAL_MS = Number(process.env.DURTSCOPE_INTERVAL_MS ?? 5 * 60 * 1000);
// How long a provider can go unsynced before it's picked up again. Same deliberate
// single-cadence simplification used by the DurtGuardian worker.
const STALE_MS = Number(process.env.DURTSCOPE_STALE_MS ?? DEFAULT_INTERVAL_MS);

async function syncProvider(row: DueIdentityProvider) {
  const decrypted = decryptSecret(row.credentialRef);
  const config = buildIdentityProviderConfig(row, decrypted);
  const identities = await collectProviderIdentities(config);

  await upsertIdentities(row.tenantId, row.id, identities.map((identity) => ({
    externalId: identity.id,
    name: identity.name,
    kind: identity.type,
    status: identity.status,
    permissions: identity.permissions,
    ipAddresses: identity.ipAddresses,
    riskScore: buildIdentityRisk(identity),
    lastSeenAt: identity.lastSeen,
    credentials: identity.credentials,
  })));
  await touchIdentityProviderSync(row.id);
  await updateIdentityProviderHealth(row.id, { status: 'healthy' });

  console.log(JSON.stringify({
    status: 'sync-complete',
    tenantId: row.tenantId,
    provider: row.kind,
    displayName: row.displayName,
    identityCount: identities.length,
  }));
}

export async function runCycle() {
  const due = await listDueIdentityProviders(STALE_MS);
  let failed = 0;
  for (const row of due) {
    try {
      await syncProvider(row);
    } catch (error) {
      failed += 1;
      const message = error instanceof Error ? error.message : String(error);
      console.error(JSON.stringify({
        status: 'sync-failed',
        tenantId: row.tenantId,
        provider: row.kind,
        displayName: row.displayName,
        error: message,
      }));
      await updateIdentityProviderHealth(row.id, { status: 'error', lastError: message }).catch(() => {});
    }
  }

  await upsertWorkerHeartbeat('durtscope', {
    status: failed > 0 && failed === due.length && due.length > 0 ? 'unhealthy' : 'healthy',
    detail: { providersSynced: due.length, providersFailed: failed },
  }).catch((error) => {
    console.error(JSON.stringify({ status: 'heartbeat-failed', error: error instanceof Error ? error.message : String(error) }));
  });
}

if (import.meta.main) {
  console.log(`DurtScope worker started - centralized ITDR, checking every ${DEFAULT_INTERVAL_MS}ms`);

  // Backoff: sem isso, uma queda do Postgres (container reiniciando, rede instável) derruba o
  // processo no primeiro ciclo - a exceção escapa do runCycle e mata o worker. Com backoff o
  // worker fica degradado (5s, 10s, 20s... até o teto de um ciclo normal) em vez de morrer.
  const CYCLE_FAIL_BASE_MS = 5_000;
  const delay = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

  async function runCycleWithBackoff() {
    let attempt = 0;
    for (;;) {
      try {
        await runCycle();
        return;
      } catch (error) {
        attempt += 1;
        const retryInMs = Math.min(CYCLE_FAIL_BASE_MS * 2 ** (attempt - 1), DEFAULT_INTERVAL_MS);
        console.error(JSON.stringify({
          status: 'cycle-failed',
          attempt,
          retryInMs,
          error: error instanceof Error ? error.message : String(error),
        }));
        await delay(retryInMs);
      }
    }
  }

  // Loop auto-agendado (em vez de setInterval): garante que o próximo ciclo só começa depois do
  // anterior (com retries) terminar + o intervalo restante, sem ciclos sobrepostos.
  void (async () => {
    for (;;) {
      const started = Date.now();
      await runCycleWithBackoff();
      await delay(Math.max(0, DEFAULT_INTERVAL_MS - (Date.now() - started)));
    }
  })();
}
