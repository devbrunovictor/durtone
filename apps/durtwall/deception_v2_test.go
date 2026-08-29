package main

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
)

// TestOWASPProbeMarksIPAndSubsequentRealRequestIsBlocked proves the full loop the user asked for:
// an IP that hits a honeypot gets marked malicious, and that same IP is rejected on a later
// request to a REAL (non-honeypot) endpoint - even before the fleet-wide propagation round trip
// (heartbeat up, routing-table poll down) happens, since this instance already knows about its
// own pending block.
func TestOWASPProbeMarksIPAndSubsequentRealRequestIsBlocked(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("real upstream"))
	}))
	defer upstream.Close()

	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", upstream.URL, "monitor", false, false)

	scan := httptest.NewRequest(http.MethodGet, "http://durtwall.local/admin/backup", nil)
	scan.RemoteAddr = "203.0.113.7:5555"
	scanResponse := httptest.NewRecorder()
	server.ServeHTTP(scanResponse, scan)
	if scanResponse.Code == http.StatusForbidden {
		t.Fatalf("did not expect the honeypot hit itself to be rejected: %d", scanResponse.Code)
	}

	pending := server.pendingBlockedIPs.drain()
	if ips := pending["tenant-1"]; len(ips) != 1 || ips[0] != "203.0.113.7" {
		t.Fatalf("expected 203.0.113.7 to be buffered for tenant-1, got %v", pending)
	}

	// Simulate what happens after the heartbeat/poll round trip: the routing table now carries
	// this IP back in BlockedIPs for the tenant (apps/api's recordBlockedIp + listActiveRoutes).
	table := *server.routes.Load()
	table["durtwall.local"].blockedIPs = map[string]struct{}{"203.0.113.7": {}}
	server.routes.Store(&table)

	real := httptest.NewRequest(http.MethodGet, "http://durtwall.local/api/orders", nil)
	real.RemoteAddr = "203.0.113.7:6666"
	realResponse := httptest.NewRecorder()
	server.ServeHTTP(realResponse, real)
	if realResponse.Code != http.StatusForbidden {
		t.Fatalf("expected the same IP to be blocked on a real endpoint, got %d: %s", realResponse.Code, realResponse.Body.String())
	}

	other := httptest.NewRequest(http.MethodGet, "http://durtwall.local/api/orders", nil)
	other.RemoteAddr = "198.51.100.9:6666"
	otherResponse := httptest.NewRecorder()
	server.ServeHTTP(otherResponse, other)
	if otherResponse.Code == http.StatusForbidden {
		t.Fatal("did not expect an unrelated IP to be blocked")
	}
}

// TestUpstreamProxyRewritesHostHeader guards against a real bug found in this session: a request
// that comes in for one hostname (a tunnel domain, a CNAME'd domain) but is proxied to an upstream
// that validates the Host header (a CDN edge, for instance) needs the OUTBOUND Host rewritten to
// the upstream's own host - httputil.NewSingleHostReverseProxy's default Director leaves the
// original inbound Host untouched, which some CDN edges silently hang on instead of erroring.
func TestUpstreamProxyRewritesHostHeader(t *testing.T) {
	var receivedHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		receivedHost = request.Host
		writer.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "tunnel.example.com", "tenant-1", upstream.URL, "monitor", false, false)

	request := httptest.NewRequest(http.MethodGet, "http://tunnel.example.com/", nil)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)

	upstreamHost := strings.TrimPrefix(strings.TrimPrefix(upstream.URL, "http://"), "https://")
	if receivedHost != upstreamHost {
		t.Fatalf("expected the upstream to receive its own Host (%q), got %q - the inbound tunnel Host leaked through", upstreamHost, receivedHost)
	}
}

// TestHoneypotStaysReachableForAlreadyBlockedIP proves an attacker whose IP was already marked
// malicious keeps getting the convincing honeypot decoy on honeypot paths, never a blunt 403 - a
// block response on a honeypot path would tip the attacker off that they'd been detected, so
// they'd stop interacting with it (and stop leaking intel/honeytokens through it) instead of
// continuing to think it's the real app. Real (non-honeypot) endpoints still enforce the block.
func TestHoneypotStaysReachableForAlreadyBlockedIP(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("real upstream"))
	}))
	defer upstream.Close()

	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", upstream.URL, "monitor", false, false)

	table := *server.routes.Load()
	table["durtwall.local"].blockedIPs = map[string]struct{}{"203.0.113.7": {}}
	server.routes.Store(&table)

	honeypotRequest := httptest.NewRequest(http.MethodGet, "http://durtwall.local/admin/backup", nil)
	honeypotRequest.RemoteAddr = "203.0.113.7:5555"
	honeypotResponse := httptest.NewRecorder()
	server.ServeHTTP(honeypotResponse, honeypotRequest)
	if honeypotResponse.Code == http.StatusForbidden {
		t.Fatalf("expected the already-blocked IP to still get the honeypot decoy, got a blunt 403")
	}

	realRequest := httptest.NewRequest(http.MethodGet, "http://durtwall.local/api/orders", nil)
	realRequest.RemoteAddr = "203.0.113.7:5555"
	realResponse := httptest.NewRecorder()
	server.ServeHTTP(realResponse, realRequest)
	if realResponse.Code != http.StatusForbidden {
		t.Fatalf("expected the same blocked IP to still be rejected on a REAL endpoint, got %d", realResponse.Code)
	}
}

// TestExcludePathsSkipsWAFInspection proves config.yaml's exclude_paths (e.g. "/socket.io/*")
// bypasses Coraza entirely for matching paths - an escape hatch for protocol-level traffic
// (WebSocket/long-polling handshakes) that legitimate CRS rules sometimes flag as anomalous.
func TestExcludePathsSkipsWAFInspection(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("upstream ok"))
	}))
	defer upstream.Close()

	config := defaultConfig()
	config.ExcludePaths = []string{"/socket.io/*"}
	server, err := newServer(config)
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	seedRoute(t, server, "durtwall.local", "tenant-1", upstream.URL, "block", false, false)

	// A payload that would normally trip the SQLi rule (id:100001, waf.go) - excluded path should
	// sail through untouched instead of getting a 403.
	request := httptest.NewRequest(http.MethodGet, "http://durtwall.local/socket.io/?sql=%27%20OR%20%271%27=%271", nil)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("expected the excluded path to skip WAF inspection and reach the upstream, got %d: %s", response.Code, response.Body.String())
	}
}

func TestShapeProfileClassifiesAndGeneratesMatchingToken(t *testing.T) {
	profile := &shapeProfile{}
	profile.observe(shapeKindAuthorization, "Bearer sk_live_abcdEFGH12345678")

	signature, ok := profile.best()
	if !ok {
		t.Fatal("expected a signature to have been observed")
	}
	if signature.charset != "alnum" {
		t.Fatalf("expected alnum charset, got %q", signature.charset)
	}
	if !strings.HasPrefix(signature.prefix, "Bearer ") {
		t.Fatalf("expected the Bearer scheme to be detected as part of the prefix, got %q", signature.prefix)
	}

	generated := generateShapedToken(signature, "tenant-99")
	if !strings.HasPrefix(generated, signature.prefix) {
		t.Fatalf("expected generated token to carry the observed prefix, got %q", generated)
	}
	if strings.Contains(generated, "sk_live_abcdEFGH12345678") {
		t.Fatal("generated token must never contain the real observed value")
	}
}

func TestShapeProfileFallsBackWhenNothingObserved(t *testing.T) {
	profile := &shapeProfile{}
	if _, ok := profile.best(); ok {
		t.Fatal("expected no signature for a fresh, unobserved profile")
	}
	route := &tenantRoute{tenantID: "tenant-1", shapeProfile: profile}
	value := honeytokenValueForRoute(route)
	if value != honeytokenValueFor("tenant-1") {
		t.Fatalf("expected the fixed fallback shape when nothing has been observed, got %q", value)
	}
}

func TestStaticHoneypotServesAdminTemplateVerbatim(t *testing.T) {
	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()

	parsed, _ := url.Parse("http://127.0.0.1:1")
	table := routingTable{
		"durtwall.local": {
			tenantID:               "tenant-1",
			mode:                   "monitor",
			upstream:               "http://127.0.0.1:1",
			proxy:                  httputil.NewSingleHostReverseProxy(parsed),
			waf:                    server.waf,
			honeypotMode:           "static",
			honeypotStaticTemplate: &honeypotTemplate{Status: 418, Body: `{"teapot":true}`},
			shapeProfile:           &shapeProfile{},
		},
	}
	server.routes.Store(&table)

	request := httptest.NewRequest(http.MethodGet, "http://durtwall.local/admin", nil)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)

	if response.Code != http.StatusTeapot {
		t.Fatalf("expected the admin-authored status 418, got %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), `"teapot":true`) || !strings.Contains(response.Body.String(), "durtone_honeytoken") {
		t.Fatalf("expected the static template body plus an injected honeytoken, got %s", response.Body.String())
	}
}

func TestDynamicHoneypotFabricatesFromResponseShape(t *testing.T) {
	server, err := newServer(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()

	parsed, _ := url.Parse("http://127.0.0.1:1")
	table := routingTable{
		"durtwall.local": {
			tenantID:     "tenant-1",
			mode:         "monitor",
			upstream:     "http://127.0.0.1:1",
			proxy:        httputil.NewSingleHostReverseProxy(parsed),
			waf:          server.waf,
			honeypotMode: "dynamic",
			knownEndpoints: []knownEndpoint{
				{method: "GET", path: "/api/users/17", documented: true, responseShape: map[string]string{"email": "string", "active": "boolean"}},
			},
			shapeProfile: &shapeProfile{},
		},
	}
	server.routes.Store(&table)

	// Must be a path isOWASPProbe actually flags, so ServeHTTP routes it to the honeypot instead
	// of proxying to the (nonexistent) real upstream.
	request := httptest.NewRequest(http.MethodGet, "http://durtwall.local/admin/users/999999", nil)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)

	body := response.Body.String()
	if !strings.Contains(body, `"email"`) || !strings.Contains(body, `"active"`) {
		t.Fatalf("expected the fabricated body to use the real field names from responseShape, got %s", body)
	}
	if strings.Contains(body, `"data":{`) {
		t.Fatalf("expected the responseShape skeleton to replace the generic {id,data} envelope, got %s", body)
	}
}
