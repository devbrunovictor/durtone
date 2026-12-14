package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3/types"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to the DurtWall YAML configuration")
	discover := flag.Bool("discover", false, "analyze DurtWall JSON logs instead of starting the proxy")
	logsPath := flag.String("logs", "", "JSON log file to analyze with -discover")
	openAPIPath := flag.String("openapi", "", "OpenAPI JSON file used to identify Shadow APIs")
	outputPath := flag.String("output", "", "optional JSON output path for discovered endpoints")
	webhook := flag.String("webhook", "", "optional webhook URL for Shadow API alerts")
	flag.Parse()
	if *discover {
		if *logsPath == "" {
			log.Fatal("-logs is required with -discover")
		}
		items, err := discoverEndpoints(*logsPath, *openAPIPath)
		if err != nil {
			log.Fatal(err)
		}
		data, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			log.Fatal(err)
		}
		if *outputPath != "" {
			if err := os.WriteFile(*outputPath, data, 0o600); err != nil {
				log.Fatal(err)
			}
		} else {
			fmt.Println(string(data))
		}
		if err := sendShadowAlerts(*webhook, items); err != nil {
			log.Fatal(err)
		}
		return
	}
	config, err := loadConfigIfPresent(*configPath)
	if err != nil {
		log.Fatal(err)
	}
	server, err := newServer(config)
	if err != nil {
		log.Fatal(err)
	}
	defer server.close()
	address := ":" + strconv.Itoa(config.Port)
	log.Printf("DurtWall edge proxy listening on http://localhost%s (routing table from %s)", address, config.ControlPlaneURL)
	log.Fatal(http.ListenAndServe(address, server))
}

func loadConfigIfPresent(path string) (Config, error) {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return loadConfig("")
		}
		return Config{}, err
	}
	return loadConfig(path)
}

// tenantRoute is one hostname's resolved routing entry - which tenant it belongs to, where to
// proxy traffic, and that tenant's WAF mode/deception settings. Built fresh from the routing
// table on every poll (see routing.go); reads of the current table happen through
// proxyServer.routes without a lock, swapped atomically like the single-tenant liveState it
// replaces.
type tenantRoute struct {
	tenantID        string
	mode            string
	upstream        string
	alertWebhookURL string
	stealth         bool
	honeytokens     bool
	proxy           *httputil.ReverseProxy
	knownEndpoints  []knownEndpoint
	// waf is this tenant's compiled engine: the shared base engine for tenants with no custom
	// rules, or a per-tenant one (see wafCache) stacking their SecLang rules on top of it.
	waf *wafEngine
	// honeypotMode/honeypotStaticTemplate control what the synthetic honeypot fabricates for this
	// tenant (honeypot.go) - "dynamic" (default, built from knownEndpoints' response shape) or
	// "static" (honeypotStaticTemplate verbatim).
	honeypotMode           string
	honeypotStaticTemplate *honeypotTemplate
	// blockedIPs are this tenant's currently-active malicious IPs (hit a honeypot, TTL not yet
	// expired) - checked in ServeHTTP before the rate limiter even runs. See ipblock.go/routing.go.
	blockedIPs map[string]struct{}
	// shapeProfile is the SAME persistent object across every routing-table rebuild (fetched by
	// tenant ID from proxyServer.shapeProfileFor, not stored per-poll) - see shape.go.
	shapeProfile *shapeProfile
	// probeWhitelist is this tenant's own escape hatch for a legitimate path that happens to match
	// an isOWASPProbe marker (dashboard WAF "Decepção" tab) - see deception.go.
	probeWhitelist []string
}

type routingTable map[string]*tenantRoute

type proxyServer struct {
	config            Config
	routes            atomic.Pointer[routingTable]
	limiter           *tokenBucketLimiter
	waf               *wafEngine
	wafCache          *wafCache
	logger            *requestLogger
	honeypot          honeypotStrategy
	honeypotMode      string
	stopPoll          context.CancelFunc
	pendingBlockedIPs *pendingBlockedIPs
	// shapeProfiles holds one *shapeProfile per tenant ID, surviving across routing-table
	// rebuilds (unlike tenantRoute, which is rebuilt from scratch every poll) - see shape.go and
	// shapeProfileFor.
	shapeProfiles sync.Map
}

// shapeProfileFor returns the persistent shapeProfile for a tenant, creating one on first use.
// Called from applyRoutingTable (routing.go) on every poll so the SAME object is threaded into
// each rebuilt tenantRoute rather than losing observation history every 15s.
func (server *proxyServer) shapeProfileFor(tenantID string) *shapeProfile {
	value, _ := server.shapeProfiles.LoadOrStore(tenantID, &shapeProfile{})
	return value.(*shapeProfile)
}

func (server *proxyServer) close() {
	if server.stopPoll != nil {
		server.stopPoll()
	}
	server.honeypot.Close()
	_ = server.logger.close()
}

func newServer(config Config) (*proxyServer, error) {
	waf, err := newWAF(config)
	if err != nil {
		return nil, err
	}
	logger, err := newRequestLogger(config.LogFile, config.ControlPlaneURL, config.FleetToken)
	if err != nil {
		return nil, err
	}
	// The synthetic honeypot is the default: no external infra, works identically on a shared
	// multi-tenant fleet. config.Honeypot opts into the isolated Docker-backed one instead, which
	// needs a local Docker daemon (standalone/local use only) but is a more convincing decoy since
	// it's a real, if shared, environment rather than a fabricated response.
	honeypotMode := "synthetic"
	var honeypot honeypotStrategy = newSyntheticHoneypot()
	if config.Honeypot {
		docker, err := newDockerHoneypotManager(config)
		if err != nil {
			return nil, fmt.Errorf("create honeypot manager: %w", err)
		}
		honeypot = docker
		honeypotMode = "docker"
	}
	server := &proxyServer{config: config, limiter: newTokenBucketLimiter(config.RateLimit, config.RateBurst), waf: waf, wafCache: newWAFCache(), logger: logger, honeypot: honeypot, honeypotMode: honeypotMode, pendingBlockedIPs: newPendingBlockedIPs()}
	empty := routingTable{}
	server.routes.Store(&empty)
	server.startRoutingPoll()
	return server, nil
}

// resolveRoute looks up the incoming request's Host (stripped of a port, if any) in the current
// routing table. Returns nil for a Host the fleet doesn't have an active domain for.
func (server *proxyServer) resolveRoute(host string) *tenantRoute {
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	table := server.routes.Load()
	if table == nil {
		return nil
	}
	route, ok := (*table)[hostname]
	if !ok {
		return nil
	}
	return route
}

// observeRequestShape updates the tenant's shapeProfile from headers a real, legitimate request
// happens to carry - see shape.go for why only derived metadata (never the header value itself)
// ends up stored.
func (server *proxyServer) observeRequestShape(route *tenantRoute, request *http.Request) {
	if route == nil || route.shapeProfile == nil {
		return
	}
	if auth := request.Header.Get("Authorization"); auth != "" {
		route.shapeProfile.observe(shapeKindAuthorization, auth)
	}
	if apiKey := request.Header.Get("X-Api-Key"); apiKey != "" {
		route.shapeProfile.observe(shapeKindApiKey, apiKey)
	}
	if cookie := request.Header.Get("Cookie"); cookie != "" {
		route.shapeProfile.observe(shapeKindCookie, cookie)
	}
}

func (server *proxyServer) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	started := time.Now()
	route := server.resolveRoute(request.Host)
	if route == nil {
		log.Printf("durtwall: no active route for host %q", request.Host)
		writeJSONError(writer, http.StatusNotFound, "domain not configured")
		return
	}
	clientIP := clientKey(request)
	// isOWASPProbe() (OWASP-Top-Ten-flavored probe signal: admin/config/VCS exposure, path
	// traversal - A01/A05) is checked FIRST, before the IP-block and rate-limit checks below, on
	// purpose: once an IP is confirmed malicious it must keep seeing the same convincing decoy on
	// honeypot paths. Serving it a blunt 403 here instead would tip the attacker off that they've
	// been detected, so they'd stop interacting with the honeypot instead of continuing to leak
	// intel (and honeytokens) through it - the whole point of a honeypot is that it's always
	// reachable, unconditionally, for exactly the IPs it already caught.
	if isOWASPProbe(request, route.probeWhitelist) {
		server.pendingBlockedIPs.report(route.tenantID, clientIP)
		status, err := server.honeypot.Respond(context.Background(), route, request, writer)
		if err != nil {
			server.logger.request(route.tenantID, request, http.StatusServiceUnavailable, elapsedMilliseconds(started), true, "honeypot_error")
			writeJSONError(writer, http.StatusServiceUnavailable, "honeypot unavailable")
			return
		}
		server.logger.request(route.tenantID, request, status, elapsedMilliseconds(started), true, "honeypot")
		return
	}
	if _, blocked := route.blockedIPs[clientIP]; blocked {
		server.logger.request(route.tenantID, request, http.StatusForbidden, elapsedMilliseconds(started), true, "ip_blocked")
		writeJSONError(writer, http.StatusForbidden, "blocked")
		return
	}
	if !server.limiter.allow(clientIP, started) {
		server.logger.request(route.tenantID, request, http.StatusTooManyRequests, elapsedMilliseconds(started), true, "rate_limit")
		writeJSONError(writer, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	var interruption *types.Interruption
	// ExcludePaths (config.yaml, process-wide) skips Coraza entirely for known-noisy protocol
	// traffic (e.g. "/socket.io/*") that legitimate CRS rules sometimes flag as anomalous - an
	// operator-controlled escape hatch, not a per-tenant policy.
	if !matchesAnyPathPattern(request.URL.Path, server.config.ExcludePaths) {
		var err error
		interruption, err = route.waf.inspect(request)
		if err != nil {
			server.logger.request(route.tenantID, request, http.StatusInternalServerError, elapsedMilliseconds(started), true, "waf_error")
			writeJSONError(writer, http.StatusInternalServerError, "WAF inspection failed")
			return
		}
	}
	if interruption != nil && route.mode == "block" {
		status := interruption.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		if route.stealth {
			server.logger.request(route.tenantID, request, http.StatusOK, elapsedMilliseconds(started), true, "stealth")
			writer.WriteHeader(http.StatusOK)
			return
		}
		server.logger.request(route.tenantID, request, status, elapsedMilliseconds(started), true, wafReason(interruption))
		writeJSONError(writer, status, "request blocked by DurtWall")
		return
	}
	// Only observed on this legit-passthrough path (WAF already passed, not honeypot, not
	// blocked) - never from honeypot or rejected traffic, so a shape profile only ever reflects
	// what real, allowed requests actually look like. See shape.go.
	server.observeRequestShape(route, request)
	if route.honeytokens {
		buffer := newBufferedResponseWriter()
		route.proxy.ServeHTTP(buffer, request)
		body, injected := injectHoneytoken(buffer.body, buffer.header.Get("Content-Type"), route)
		if injected {
			buffer.body = body
			buffer.header.Set("Content-Length", strconv.Itoa(len(body)))
		}
		buffer.flushTo(writer)
		// blocked=false here even when interruption!=nil (mode=="monitor") because the request
		// was forwarded to the upstream - by definition it was not blocked. The reason field
		// still carries the WAF rule ID (waf_monitor:rule_N) for diagnosis.
		server.logger.request(route.tenantID, request, buffer.status, elapsedMilliseconds(started), false, reasonFor(interruption))
		return
	}
	// The normal passthrough path captures the upstream response (status, content-type, security
	// headers, small-JSON shape) while still streaming it to the client - the captured metadata
	// ships with the request log so DurtShield learns the real surface (and the honeypot can
	// mirror it). responseCapture forwards everything, so the client sees an identical response.
	capture := newResponseCapture(writer)
	route.proxy.ServeHTTP(capture, request)
	// Same logic: blocked=false because the request reached the upstream - a WAF match in
	// monitor mode is logged via reasonFor (waf_monitor:rule_N), not as a blocked request.
	server.logger.requestWithCapture(route.tenantID, request, capture.status, elapsedMilliseconds(started), false, reasonFor(interruption), capture.responseShape(), capture.contentType, capture.securityHeadersReport())
}

func elapsedMilliseconds(started time.Time) int { return int(time.Since(started) / time.Millisecond) }

// reasonFor includes the matched Coraza rule ID (when there was a match) so a WAF hit is
// self-diagnosing from the request log alone - e.g. investigating a false positive no longer
// requires reproducing the request against a live Coraza instance just to find which rule fired.
func reasonFor(interruption *types.Interruption) string {
	if interruption != nil {
		return fmt.Sprintf("waf_monitor:rule_%d", interruption.RuleID)
	}
	return ""
}

// wafReason formats the blocking reason with the rule ID and, when present, the interruption
// Data (the rule's logdata - e.g. CRS rule 200002's reqbody_error_msg) so body-parse failures
// are self-diagnosing from the request log alone.
func wafReason(interruption *types.Interruption) string {
	if interruption == nil {
		return ""
	}
	if interruption.Data != "" {
		return fmt.Sprintf("waf:rule_%d: %s", interruption.RuleID, interruption.Data)
	}
	return fmt.Sprintf("waf:rule_%d", interruption.RuleID)
}

type responseStatusWriter struct {
	http.ResponseWriter
	code int
}

func (writer *responseStatusWriter) WriteHeader(code int) {
	writer.code = code
	writer.ResponseWriter.WriteHeader(code)
}
func (writer *responseStatusWriter) Write(body []byte) (int, error) {
	if writer.code == 0 {
		writer.code = http.StatusOK
	}
	return writer.ResponseWriter.Write(body)
}
func (writer *responseStatusWriter) status() int {
	if writer.code == 0 {
		return http.StatusOK
	}
	return writer.code
}
