package main

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// seedRoute installs a single-entry routing table directly, bypassing the poll loop - the same
// atomic swap the real poller uses (routing.go's applyRoutingTable), just with test-controlled data.
func seedRoute(t *testing.T, server *proxyServer, hostname, tenantID, upstreamURL, mode string, stealth, honeytokens bool) {
	parsed, err := url.Parse(upstreamURL)
	if err != nil {
		t.Fatalf("invalid test upstream URL %q: %v", upstreamURL, err)
	}
	table := routingTable{
		hostname: {
			tenantID:    tenantID,
			mode:        mode,
			upstream:    upstreamURL,
			stealth:     stealth,
			honeytokens: honeytokens,
			proxy:       newUpstreamProxy(parsed),
			waf:         server.waf,
		},
	}
	server.routes.Store(&table)
}

func TestTokenBucketLimiter(t *testing.T) {
	limiter := newTokenBucketLimiter(1, 2)
	if !limiter.allow("client", time.Now()) || !limiter.allow("client", time.Now()) {
		t.Fatal("expected burst requests to pass")
	}
	if limiter.allow("client", time.Now()) {
		t.Fatal("expected third request to be limited")
	}
}

func TestUnknownHostReturns404(t *testing.T) {
	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://nobody-configured-this.example.com/", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for an unrecognized host, got %d", response.Code)
	}
}

func TestMultiTenantHostRouting(t *testing.T) {
	upstreamA := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(writer, "tenant-a")
	}))
	defer upstreamA.Close()
	upstreamB := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(writer, "tenant-b")
	}))
	defer upstreamB.Close()

	config := defaultConfig()
	config.RulesFile = ""
	server, err := newServer(config)
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()

	parsedA, _ := url.Parse(upstreamA.URL)
	parsedB, _ := url.Parse(upstreamB.URL)
	server.routes.Store(&routingTable{
		"a.test": {tenantID: "tenant-a", mode: "monitor", upstream: upstreamA.URL, proxy: newUpstreamProxy(parsedA), waf: server.waf},
		"b.test": {tenantID: "tenant-b", mode: "monitor", upstream: upstreamB.URL, proxy: newUpstreamProxy(parsedB), waf: server.waf},
	})

	responseA := httptest.NewRecorder()
	server.ServeHTTP(responseA, httptest.NewRequest(http.MethodGet, "http://a.test/", nil))
	if responseA.Body.String() != "tenant-a" {
		t.Fatalf("expected Host a.test to reach tenant A's upstream, got %q", responseA.Body.String())
	}

	responseB := httptest.NewRecorder()
	server.ServeHTTP(responseB, httptest.NewRequest(http.MethodGet, "http://b.test/", nil))
	if responseB.Body.String() != "tenant-b" {
		t.Fatalf("expected Host b.test to reach tenant B's upstream, got %q", responseB.Body.String())
	}
}

func TestDurtWallBlocksSQLInjection(t *testing.T) {
	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", "http://127.0.0.1:1", "block", false, false)
	request := httptest.NewRequest(http.MethodGet, "http://durtwall.local/?id=1%27%20OR%20%271%27=%271", nil)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", response.Code, response.Body.String())
	}
}

// expectBlocked sends request through a block-mode server and asserts the request is rejected
// with 403 by the WAF - the shared harness for the attack-payload tests below.
func expectBlocked(t *testing.T, server *proxyServer, request *http.Request) {
	t.Helper()
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", response.Code, response.Body.String())
	}
}

// TestDurtWallBlocksSQLiPOSTJSON is the JSON-body regression test: before the WAF enabled
// Coraza's JSON body processor, a SQLi payload in a JSON POST body was never inspected (ARGS is
// only populated for query/urlencoded bodies). Now JSON fields reach ARGS as json.* entries and
// must be blocked just like query-string payloads.
func TestDurtWallBlocksSQLiPOSTJSON(t *testing.T) {
	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", "http://127.0.0.1:1", "block", false, false)
	request := httptest.NewRequest(http.MethodPost, "http://durtwall.local/rest/user/login",
		strings.NewReader(`{"email":"' OR '1'='1'--","password":"test"}`))
	request.Header.Set("Content-Type", "application/json")
	expectBlocked(t, server, request)
}

// TestDurtWallBlocksXSSPOSTJSON is the JSON-body XSS regression test, mirroring Juice Shop's
// persistent-XSS vector (a comment/review POSTed as JSON).
func TestDurtWallBlocksXSSPOSTJSON(t *testing.T) {
	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", "http://127.0.0.1:1", "block", false, false)
	request := httptest.NewRequest(http.MethodPost, "http://durtwall.local/rest/products/1/reviews",
		strings.NewReader(`{"message":"<iframe src=\"javascript:alert(`+"`xss`"+`)\">"}`))
	request.Header.Set("Content-Type", "application/json")
	expectBlocked(t, server, request)
}

// TestDurtWallBlocksSQLiVariants checks common SQLi evasion shapes that must all be caught by
// the hand-written rules and/or libinjection: no-quote OR, double-quote variant, trailing
// comment marker, UNION SELECT, and hex-encoded string literals.
func TestDurtWallBlocksSQLiVariants(t *testing.T) {
	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", "http://127.0.0.1:1", "block", false, false)
	payloads := []string{
		`' OR 1=1--`,
		`" OR "1"="1`,
		`admin'--`,
		`1 UNION SELECT id,email FROM users--`,
		`1' OR '1'='1' /*`,
		`' OR SLEEP(5)--`,
	}
	for _, payload := range payloads {
		encoded := url.QueryEscape(payload)
		request := httptest.NewRequest(http.MethodGet, "http://durtwall.local/search?q="+encoded, nil)
		expectBlocked(t, server, request)
	}
}

// TestDurtWallBlocksXSSQuery checks XSS variants in the query string (Juice Shop's search box
// vector) including the iframe/javascript payload and event-handler/entity-encoded forms.
func TestDurtWallBlocksXSSQuery(t *testing.T) {
	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", "http://127.0.0.1:1", "block", false, false)
	payloads := []string{
		`<iframe src="javascript:alert(` + "`xss`" + `)">`,
		`<script>alert(1)</script>`,
		`<img src=x onerror=alert(1)>`,
		`javascript:alert(1)`,
		`&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;`,
	}
	for _, payload := range payloads {
		encoded := url.QueryEscape(payload)
		request := httptest.NewRequest(http.MethodGet, "http://durtwall.local/search?q="+encoded, nil)
		expectBlocked(t, server, request)
	}
}

func TestDurtWallProxiesSafeRequest(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		_, _ = io.WriteString(writer, "upstream ok "+string(body))
	}))
	defer upstream.Close()
	config := defaultConfig()
	config.RulesFile = ""
	server, err := newServer(config)
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", upstream.URL, "monitor", false, false)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "http://durtwall.local/health", strings.NewReader(`{"safe":true}`))
	request.Header.Set("Content-Type", "application/json")
	server.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `upstream ok {"safe":true}`) {
		t.Fatalf("unexpected upstream response: %q", response.Body.String())
	}
}

func TestOWASPProbeDetection(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://durtwall.local/admin/backup", nil)
	if !isOWASPProbe(request, nil) {
		t.Fatal("expected a top-level admin-surface path (A01) to be detected")
	}
}

// TestOWASPProbeIgnoresNestedAdminNamespace guards against a real false positive found testing
// against OWASP Juice Shop: its own legitimate startup call to /rest/admin/application-configuration
// was flagged as an admin-panel probe by a raw substring match, sending real app traffic to the
// honeypot and marking the requester's IP as malicious for simply loading the page.
func TestOWASPProbeIgnoresNestedAdminNamespace(t *testing.T) {
	for _, path := range []string{"/rest/admin/application-configuration", "/rest/admin/application-version", "/api/v1/admin/settings"} {
		request := httptest.NewRequest(http.MethodGet, "http://durtwall.local"+path, nil)
		if isOWASPProbe(request, nil) {
			t.Fatalf("expected a nested /admin namespace (%s) NOT to be flagged as a probe", path)
		}
	}
}

// TestOWASPProbeRespectsTenantWhitelist proves a tenant can whitelist a legitimate path that
// would otherwise match a probe marker (dashboard WAF "Decepção" tab, configs.probe_whitelist) -
// e.g. a tenant whose real app genuinely has a top-level /admin panel for its own staff.
func TestOWASPProbeRespectsTenantWhitelist(t *testing.T) {
	whitelist := []string{"/admin/health", "/admin/status*"}
	whitelisted := httptest.NewRequest(http.MethodGet, "http://durtwall.local/admin/health", nil)
	if isOWASPProbe(whitelisted, whitelist) {
		t.Fatal("expected an exact-match whitelisted path not to be flagged")
	}
	wildcarded := httptest.NewRequest(http.MethodGet, "http://durtwall.local/admin/status/detailed", nil)
	if isOWASPProbe(wildcarded, whitelist) {
		t.Fatal("expected a wildcard-whitelisted path not to be flagged")
	}
	stillProbed := httptest.NewRequest(http.MethodGet, "http://durtwall.local/admin/backup", nil)
	if !isOWASPProbe(stillProbed, whitelist) {
		t.Fatal("expected a non-whitelisted admin path to still be flagged")
	}
}

func TestHoneytokenInjection(t *testing.T) {
	route := &tenantRoute{tenantID: "tenant-1"}
	body, injected := injectHoneytoken([]byte(`{"ok":true}`), "application/json", route)
	if !injected || !strings.Contains(string(body), "durtone_honeytoken") {
		t.Fatalf("expected honeytoken in response: %s", body)
	}
	if _, injected := injectHoneytoken([]byte(`plain`), "text/plain", route); injected {
		t.Fatal("did not expect injection for non-JSON response")
	}
}

func TestHoneytokenEncodesTenantForCallbackTracing(t *testing.T) {
	route := &tenantRoute{tenantID: "tenant-42"}
	body, injected := injectHoneytoken([]byte(`{"ok":true}`), "application/json", route)
	if !injected {
		t.Fatalf("expected injection: %s", body)
	}
	token := honeytokenValueFor("tenant-42")
	if !strings.Contains(string(body), token) {
		t.Fatalf("expected the injected token to match honeytokenValueFor's output, got %s", body)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected a 3-segment JWT-shaped token, got %q", token)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("payload segment should be valid base64url: %v", err)
	}
	if !strings.Contains(string(decoded), `"tid":"tenant-42"`) {
		t.Fatalf("expected the payload to encode the tenant id, got %s", decoded)
	}
}

func TestDurtWallInjectsHoneytokenIntoJSONResponse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"ok":true}`)
	}))
	defer upstream.Close()
	config := defaultConfig()
	config.RulesFile = ""
	server, err := newServer(config)
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", upstream.URL, "block", false, true)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://durtwall.local/data", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "durtone_honeytoken") {
		t.Fatalf("unexpected JSON response: %d %q", response.Code, response.Body.String())
	}
}

func TestStealthModeReturnsEmptyOK(t *testing.T) {
	config := defaultConfig()
	server, err := newServer(config)
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", "http://127.0.0.1:1", "block", true, false)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://durtwall.local/?id=1%27%20OR%20%271%27=%271", nil))
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("expected empty 200 stealth response, got %d %q", response.Code, response.Body.String())
	}
}

// fakeHoneypotManager proves honeypotStrategy is genuinely swappable (see honeypot.go) - a future
// Fly Machines-backed strategy just needs to satisfy this same interface.
type fakeHoneypotManager struct{}

func (fakeHoneypotManager) Respond(_ context.Context, _ *tenantRoute, _ *http.Request, writer http.ResponseWriter) (int, error) {
	writer.WriteHeader(http.StatusTeapot)
	return http.StatusTeapot, nil
}

func (fakeHoneypotManager) Close() {}

func (fakeHoneypotManager) Healthy(context.Context) bool { return true }

func TestHoneypotStrategyIsSwappable(t *testing.T) {
	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	server.honeypot = fakeHoneypotManager{}
	seedRoute(t, server, "durtwall.local", "tenant-1", "http://127.0.0.1:1", "block", false, false)

	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://durtwall.local/admin/backup", nil))
	if response.Code != http.StatusTeapot {
		t.Fatalf("expected ServeHTTP to dispatch the scan to the swapped-in honeypot strategy, got %d", response.Code)
	}
}
