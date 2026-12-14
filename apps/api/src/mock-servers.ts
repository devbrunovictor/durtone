/**
 * Mock feed server para testes E2E do DurtMask.
 * Serve um feed de vazamentos falso e um proxy de eco de IP.
 * Uso: bun run src/mock-servers.ts
 */

const FEED_PORT = 3003;
const PROXY_PORT = 3004;

const MOCK_LEAKS = {
  items: [
    {
      source: "darkweb/pastebin",
      severity: "critical",
      title: "Vazamento de CPFs — 10 mil registros",
      description: "Lista de CPFs com nomes e datas de nascimento encontrada em paste público.",
      data_types: ["cpf", "name", "birth_date"],
      matched_domains: ["empresa-cliente.com.br"],
      matched_emails: ["admin@empresa-cliente.com.br"],
      first_seen: new Date().toISOString(),
    },
    {
      source: "telegram/leak-monitor",
      severity: "high",
      title: "Token de API exposto em repositório público",
      description: "Token de integração com serviço de pagamento exposto em GitHub.",
      data_types: ["token", "email"],
      matched_domains: [],
      matched_emails: ["dev@empresa-cliente.com.br"],
      first_seen: new Date(Date.now() - 86400000).toISOString(),
    },
    {
      source: "forum/exploit",
      severity: "medium",
      title: "Base de e-mails de marketing",
      description: "Base de 5 mil e-mails com nomes e telefones circulando em fórum.",
      data_types: ["email", "name", "phone"],
      matched_domains: ["empresa-cliente.com.br"],
      matched_emails: ["marketing@empresa-cliente.com.br", "sac@empresa-cliente.com.br"],
      first_seen: new Date(Date.now() - 172800000).toISOString(),
    },
  ],
};

// Feed server
Bun.serve({
  port: FEED_PORT,
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/feed") {
      // Simula latência de feed real
      await new Promise((r) => setTimeout(r, 300));
      return new Response(JSON.stringify(MOCK_LEAKS), {
        headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
      });
    }
    // Health check
    if (url.pathname === "/health") {
      return new Response(JSON.stringify({ status: "ok", service: "mock-feed" }), {
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("not found", { status: 404 });
  },
});

// Proxy mock — ecoa o IP do cliente como api.ipify.org faria
let requestCount = 0;
Bun.serve({
  port: PROXY_PORT,
  async fetch(req) {
    requestCount++;
    // Simula latência de proxy
    await new Promise((r) => setTimeout(r, 100));

    // Responde como ipify
    const url = new URL(req.url);
    if (url.pathname === "/" || url.pathname === "/json") {
      return new Response(JSON.stringify({ ip: `203.0.113.${(requestCount % 254) + 1}` }), {
        headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
      });
    }
    if (url.pathname === "/health") {
      return new Response(JSON.stringify({ status: "ok", service: "mock-proxy" }), {
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("not found", { status: 404 });
  },
});

console.log(`📡 Mock feed server: http://localhost:${FEED_PORT}/feed`);
console.log(`🌐 Mock proxy server: http://localhost:${PROXY_PORT}/`);