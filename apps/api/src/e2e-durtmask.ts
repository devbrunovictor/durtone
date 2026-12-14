// E2E Test: DurtMask full flow with local auth (no token needed in .env.test)
// Rode com: bun --env-file=.env.test scripts/e2e-durtmask.ts (a partir de apps/api, com a API de pé)
const api = "http://localhost:3000";
const results: Record<string, unknown> = {};

type ReqOptions = RequestInit & { headers?: Record<string, string> };

async function req(path: string, options: ReqOptions = {}) {
  const res = await fetch(api + path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
    signal: AbortSignal.timeout(20000),
  });
  const text = await res.text();
  let body = null;
  try { body = JSON.parse(text); } catch {}
  return { status: res.status, body };
}

// 1. Health
results.health = await req("/health");

// 2. Anonymize via Presidio (PRESIDIO_URL=http://localhost:9000)
results.anonymizePresidio = await req("/api/v1/durtmask/anonymize", {
  method: "POST",
  body: JSON.stringify({ text: "Meu email é maria@empresa.com.br e telefone (11) 98765-4321", mode: "fake" }),
});

// 3. Anonymize JSON via Presidio
results.anonymizeJson = await req("/api/v1/durtmask/anonymize", {
  method: "POST",
  body: JSON.stringify({ json: { nome: "Maria Souza", cpf: "529.982.247-25", email: "maria@empresa.com.br" }, mode: "mask" }),
});

// 4. Proxy config (GET)
results.proxyGet = await req("/api/v1/durtmask/proxy");

// 5. Enable proxy + test connection through mock proxy
results.proxyEnable = await req("/api/v1/durtmask/proxy", {
  method: "PUT",
  body: JSON.stringify({ enabled: true }),
});
results.proxyTest = await req("/api/v1/durtmask/proxy/test", { method: "POST" });

// 6. Leaks (should show mock feed status + seeds)
results.leaks = await req("/api/v1/durtmask/leaks");

// 7. Feed status (configured = true)
results.feedStatus = await req("/api/v1/durtmask/feed/status");

// 8. Feed poll (ingests from mock server)
results.feedPoll = await req("/api/v1/durtmask/feed/poll", { method: "POST" });

// 9. Leaks after poll (should have 3 mock feed items + 3 seeds = 6)
results.leaksAfter = await req("/api/v1/durtmask/leaks");

console.log(JSON.stringify(results, null, 2));
