import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decryptSecret } from '@durtone/crypto';
import { buildProwlerCommand, cleanupCredentialEnv, compareWithBaseline, computeBaselineHash, credentialEnv, parseOcsfFindings, summarizeFindings, type ScanSnapshot } from './cspm';
import { getLatestScan, listDueCloudAccounts, persistScan, touchCloudAccountScan, updateCloudAccountHealth, upsertWorkerHeartbeat, type DueCloudAccount } from './storage';

const DEFAULT_INTERVAL_MS = Number(process.env.DURTGUARDIAN_INTERVAL_MS ?? 5 * 60 * 1000);
const STALE_MS = Number(process.env.DURTGUARDIAN_STALE_MS ?? DEFAULT_INTERVAL_MS);
// Timeout máximo para um scan Prowler — evita que processo travado bloqueie o ciclo inteiro
const PROWLER_TIMEOUT_MS = Number(process.env.DURTGUARDIAN_PROWLER_TIMEOUT_MS ?? 10 * 60 * 1000);
const OUTPUT_FILENAME = 'durtguardian-scan';

async function runProwlerScan(provider: string, accountId: string, decryptedCredential: string): Promise<ScanSnapshot> {
  const outputDir = mkdtempSync(join(tmpdir(), 'durtguardian-'));
  const command = buildProwlerCommand({ provider, accountId, outputDirectory: outputDir, outputFilename: OUTPUT_FILENAME });
  const credentialEnvVars = credentialEnv(provider, decryptedCredential);
  try {
    const child = Bun.spawn({
      cmd: command,
      stdout: 'pipe',
      stderr: 'pipe',
      env: { ...process.env, ...credentialEnvVars },
    });

    const stderr = await new Response(child.stderr).text();

    // Timeout para evitar que Prowler travado bloqueie o ciclo inteiro
    const exitCode = await Promise.race([
      child.exited,
      new Promise<never>((_, reject) => setTimeout(() => {
        child.kill();
        reject(new Error(`Prowler scan timed out after ${PROWLER_TIMEOUT_MS}ms — process killed`));
      }, PROWLER_TIMEOUT_MS)),
    ]);

    // Prowler's own exit code 3 means "scan completed, some checks failed" - that's the whole
    // point of a CSPM scan (we WANT to see the failures), not an actual tool error. Only treat
    // other non-zero codes (auth failure, invalid args, crash) as a real scan failure.
    if (exitCode !== 0 && exitCode !== 3) {
      throw new Error(stderr || `prowler exited with code ${exitCode}`);
    }

    // Prowler only writes the output file when there's at least one finding (see
    // OCSF.transform/batch_write_data_to_file - `if not findings: return` and `and self._data`
    // both skip writing anything for a clean/empty scan) - a missing file here means zero
    // findings, not a failure, since we already threw above on a real non-zero/non-3 exit.
    const outputPath = join(outputDir, `${OUTPUT_FILENAME}.ocsf.json`);
    let raw = '[]';
    try {
      raw = readFileSync(outputPath, 'utf8');
    } catch (error) {
      if ((error as { code?: string }).code !== 'ENOENT') throw new Error(`unable to read Prowler output: ${String(error)}`);
    }
    try {
      return { provider, accountId, timestamp: new Date().toISOString(), findings: parseOcsfFindings(raw) };
    } catch (error) {
      throw new Error(`unable to parse Prowler output: ${String(error)}`);
    }
  } finally {
    cleanupCredentialEnv(credentialEnvVars);
    rmSync(outputDir, { recursive: true, force: true });
  }
}

async function scanCloudAccount(account: DueCloudAccount) {
  const credential = decryptSecret(account.credentialRef);
  const snapshot = await runProwlerScan(account.provider, account.accountId, credential);
  const summary = summarizeFindings(snapshot.findings);

  const previous = await getLatestScan(account.tenantId, account.provider, account.accountId);
  const previousFindings = Array.isArray(previous?.findings) ? previous.findings : [];
  const drifts = previous ? compareWithBaseline({ ...snapshot, findings: previousFindings }, snapshot) : [];

  await persistScan(account.tenantId, {
    provider: snapshot.provider,
    accountId: snapshot.accountId,
    findings: snapshot.findings,
    baselineHash: computeBaselineHash(snapshot),
    drifts,
  });
  await touchCloudAccountScan(account.id);
  await updateCloudAccountHealth(account.id, { status: 'healthy' });

  console.log(JSON.stringify({
    status: 'scan-complete',
    tenantId: account.tenantId,
    provider: account.provider,
    accountId: account.accountId,
    displayName: account.displayName,
    summary,
    driftCount: drifts.length,
  }));
}

export async function runCycle() {
  const due = await listDueCloudAccounts(STALE_MS);
  let failed = 0;
  for (const account of due) {
    try {
      await scanCloudAccount(account);
    } catch (error) {
      failed += 1;
      const message = error instanceof Error ? error.message : String(error);
      console.error(JSON.stringify({
        status: 'scan-failed',
        tenantId: account.tenantId,
        provider: account.provider,
        accountId: account.accountId,
        error: message,
      }));
      await updateCloudAccountHealth(account.id, { status: 'error', lastError: message }).catch(() => {});
    }
  }

  await upsertWorkerHeartbeat('durtguardian', {
    status: failed > 0 && failed === due.length && due.length > 0 ? 'unhealthy' : 'healthy',
    detail: { accountsScanned: due.length, accountsFailed: failed },
  }).catch((error) => {
    console.error(JSON.stringify({ status: 'heartbeat-failed', error: error instanceof Error ? error.message : String(error) }));
  });
}

if (import.meta.main) {
  console.log(`DurtGuardian worker started - centralized CSPM, checking every ${DEFAULT_INTERVAL_MS}ms`);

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
