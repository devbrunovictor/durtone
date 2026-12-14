package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

const routingPollInterval = 15 * time.Second

type remoteEndpointHint struct {
	Method     string `json:"method"`
	Path       string `json:"path"`
	Documented bool   `json:"documented"`
	// ResponseShape is field-name -> JSON type observed on a real response from this endpoint
	// (e.g. {"id":"string","email":"string"}), used by the dynamic honeypot mode to fabricate a
	// response with the tenant's real field shape instead of a generic {id,data} envelope -
	// still never proxying to the real upstream. Empty until apps/api's discovery pipeline has
	// sampled at least one real response for this endpoint.
	ResponseShape map[string]string `json:"responseShape"`
	// ResponseContentType is the Content-Type the real endpoint answers with (e.g.
	// "application/json"), captured by responseCapture - the honeypot mirrors it so the decoy
	// looks like the real response. Empty until at least one real response was sampled.
	ResponseContentType string `json:"responseContentType"`
	// SecurityHeaders are which standard security headers the real response carried (present) and
	// which it lacked (missing), captured by responseCapture - lets DurtShield surface hardening
	// gaps per endpoint. Nil until a real response was sampled.
	SecurityHeaders map[string][]string `json:"securityHeaders"`
}

// honeypotTemplate is an admin-authored fixed decoy response (dashboard "Decepção" tab, static
// mode) - used verbatim instead of the fabricated dynamic response when the tenant prefers full
// control over what the honeypot shows.
type honeypotTemplate struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

type remoteRoute struct {
	Hostname        string                 `json:"hostname"`
	TenantID        string                 `json:"tenantId"`
	Upstream        string                 `json:"upstream"`
	Mode            string                 `json:"mode"`
	AlertWebhookURL string                 `json:"alertWebhookUrl"`
	Settings        map[string]interface{} `json:"settings"`
	// CustomRules is the tenant's own SecLang text (dashboard "Regras" tab), stacked on top of
	// the shared base ruleset for this tenant only - see wafCache/newTenantWAF. Empty for the
	// (typical) tenant who hasn't added any.
	CustomRules string `json:"customRules"`
	// KnownEndpoints is DurtShield's discovered-endpoint data for this tenant, used by the
	// synthetic honeypot (honeypot.go) to mimic the tenant's real API shape instead of a generic
	// decoy. Populated by apps/api's storage.listActiveRoutes.
	KnownEndpoints []remoteEndpointHint `json:"knownEndpoints"`
	// HoneypotMode is "dynamic" (fabricate from KnownEndpoints' ResponseShape, default) or
	// "static" (use HoneypotStaticTemplate verbatim) - tenant-configurable, dashboard WAF
	// "Decepção" tab. Distinct from the fleet-wide "synthetic"/"docker" honeypotMode reported in
	// the heartbeat, which is about HOW the honeypot runs, not what it fabricates.
	HoneypotMode           string            `json:"honeypotMode"`
	HoneypotStaticTemplate *honeypotTemplate `json:"honeypotStaticTemplate"`
	// BlockedIPs are this tenant's currently-active (non-expired) malicious IPs - see
	// tenantRoute.blockedIPs in main.go and apps/api's blocked_ips/recordBlockedIp.
	BlockedIPs []string `json:"blockedIps"`
	// ProbeWhitelist is the tenant's own escape hatch for a legitimate path that happens to match
	// an isOWASPProbe marker (dashboard WAF "Decepção" tab, configs.probe_whitelist) - each entry
	// a path or a path prefix ending in "*". Checked before any marker in isOWASPProbe.
	ProbeWhitelist []string `json:"probeWhitelist"`
}

type routingTableResponse struct {
	Routes []remoteRoute `json:"routes"`
}

func (server *proxyServer) startRoutingPoll() {
	if server.config.ControlPlaneURL == "" || server.config.FleetToken == "" {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	server.stopPoll = cancel
	go server.routingPollLoop(ctx)
}

func (server *proxyServer) routingPollLoop(ctx context.Context) {
	client := &http.Client{Timeout: 5 * time.Second}
	ticker := time.NewTicker(routingPollInterval)
	defer ticker.Stop()
	server.pollRoutingTableOnce(ctx, client)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			server.pollRoutingTableOnce(ctx, client)
		}
	}
}

func (server *proxyServer) pollRoutingTableOnce(ctx context.Context, client *http.Client) {
	request, err := http.NewRequest(http.MethodGet, server.config.ControlPlaneURL+"/api/v1/edge/routing-table", nil)
	if err != nil {
		return
	}
	request.Header.Set("Authorization", "Bearer "+server.config.FleetToken)
	response, err := client.Do(request)
	if err != nil {
		log.Printf("durtwall: routing table poll failed: %v", err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		log.Printf("durtwall: routing table poll returned status %d", response.StatusCode)
		return
	}
	var parsed routingTableResponse
	if err := json.NewDecoder(response.Body).Decode(&parsed); err != nil {
		log.Printf("durtwall: routing table poll decode failed: %v", err)
		return
	}
	routesApplied, ruleErrors := server.applyRoutingTable(parsed.Routes)
	server.sendHeartbeat(ctx, client, routesApplied, ruleErrors)
}

type heartbeatPayload struct {
	RoutesApplied   int               `json:"routesApplied"`
	HoneypotMode    string            `json:"honeypotMode"`
	HoneypotHealthy bool              `json:"honeypotHealthy"`
	RuleErrors      map[string]string `json:"ruleErrors,omitempty"`
	// BlockedIPs are IPs this instance saw hit a honeypot since the last heartbeat, keyed by
	// tenant ID - see pendingBlockedIPs (ipblock.go). The control plane persists them with that
	// tenant's TTL; every fleet instance (this one included) receives the full active list back
	// on its next routing-table poll via remoteRoute.BlockedIPs.
	BlockedIPs map[string][]string `json:"blockedIps,omitempty"`
}

// sendHeartbeat piggybacks on the same 15s cycle as the routing table poll - one fewer timer, and
// it only makes sense to report "DurtWall is healthy" right after actually confirming it can talk
// to the control plane. Reuses the same authenticated client/fleet token. ruleErrors carries the
// per-tenant custom-WAF-rule compile status for every tenant with non-empty CustomRules this poll
// (empty string = compiled fine) - the API persists it so the dashboard can show it.
func (server *proxyServer) sendHeartbeat(ctx context.Context, client *http.Client, routesApplied int, ruleErrors map[string]string) {
	body, err := json.Marshal(heartbeatPayload{
		RoutesApplied:   routesApplied,
		HoneypotMode:    server.honeypotMode,
		HoneypotHealthy: server.honeypot.Healthy(ctx),
		RuleErrors:      ruleErrors,
		BlockedIPs:      server.pendingBlockedIPs.drain(),
	})
	if err != nil {
		return
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.config.ControlPlaneURL+"/api/v1/edge/heartbeat", bytes.NewReader(body))
	if err != nil {
		return
	}
	request.Header.Set("Authorization", "Bearer "+server.config.FleetToken)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		log.Printf("durtwall: heartbeat failed: %v", err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		log.Printf("durtwall: heartbeat returned status %d", response.StatusCode)
	}
}

// applyRoutingTable replaces the whole routing table on every poll rather than diffing against the
// previous one - simpler, and rebuilding a handful of *httputil.ReverseProxy values every 15s is
// cheap. Revisit with an actual diff if the tenant count ever makes that measurably expensive.
// Returns the number of routes applied and, for every tenant with non-empty CustomRules this
// poll, whether their custom WAF rules compiled ("" = fine, otherwise the compile error) - see
// sendHeartbeat, which reports this back to the control plane.
func (server *proxyServer) applyRoutingTable(remoteRoutes []remoteRoute) (int, map[string]string) {
	table := routingTable{}
	ruleErrors := map[string]string{}
	for _, remote := range remoteRoutes {
		if remote.Hostname == "" || remote.TenantID == "" {
			continue
		}
		parsed, err := url.Parse(remote.Upstream)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			log.Printf("durtwall: skipping route for %s: invalid upstream %q", remote.Hostname, remote.Upstream)
			continue
		}
		mode := remote.Mode
		if mode != "block" && mode != "monitor" {
			mode = "block"
		}
		knownEndpoints := make([]knownEndpoint, 0, len(remote.KnownEndpoints))
		for _, hint := range remote.KnownEndpoints {
			knownEndpoints = append(knownEndpoints, knownEndpoint{method: hint.Method, path: hint.Path, documented: hint.Documented, responseShape: hint.ResponseShape, responseContentType: hint.ResponseContentType, securityHeaders: hint.SecurityHeaders})
		}
		blockedIPs := make(map[string]struct{}, len(remote.BlockedIPs))
		for _, ip := range remote.BlockedIPs {
			blockedIPs[ip] = struct{}{}
		}
		honeypotMode := remote.HoneypotMode
		if honeypotMode != "static" {
			honeypotMode = "dynamic"
		}
		// Custom rules only ever ADD a per-tenant engine on top of the shared base one - a
		// compile failure falls back to the base engine (the tenant keeps the baseline
		// protection, just not their broken addition) rather than breaking their traffic.
		waf := server.waf
		if remote.CustomRules != "" {
			if engine, err := server.wafCache.get(server.config, remote.CustomRules); err != nil {
				ruleErrors[remote.TenantID] = err.Error()
				log.Printf("durtwall: tenant %s custom WAF rules failed to compile, falling back to base rules: %v", remote.TenantID, err)
			} else {
				waf = engine
				ruleErrors[remote.TenantID] = ""
			}
		}
		table[remote.Hostname] = &tenantRoute{
			tenantID:               remote.TenantID,
			mode:                   mode,
			upstream:               remote.Upstream,
			alertWebhookURL:        remote.AlertWebhookURL,
			stealth:                boolSetting(remote.Settings, "stealth"),
			honeytokens:            boolSetting(remote.Settings, "honeytokens"),
			proxy:                  newUpstreamProxy(parsed),
			knownEndpoints:         knownEndpoints,
			waf:                    waf,
			honeypotMode:           honeypotMode,
			honeypotStaticTemplate: remote.HoneypotStaticTemplate,
			blockedIPs:             blockedIPs,
			probeWhitelist:         remote.ProbeWhitelist,
			// shapeProfileFor returns the SAME persistent object across routing-table rebuilds
			// (keyed by tenant ID on proxyServer, not stored in the table itself) - see shape.go.
			shapeProfile: server.shapeProfileFor(remote.TenantID),
		}
	}
	server.routes.Store(&table)
	log.Printf("durtwall: applied routing table (%d routes)", len(table))
	return len(table), ruleErrors
}

// newUpstreamProxy builds a reverse proxy to target that rewrites the outbound Host header to
// match the upstream itself, instead of httputil.NewSingleHostReverseProxy's default of silently
// forwarding whatever Host the client sent. Without this, a request that comes in for one hostname
// (e.g. a tunnel or a CNAME'd domain) but is proxied to an upstream that validates Host (a
// CDN/virtual-hosting edge, for instance) gets a Host it doesn't recognize - some such edges error
// cleanly, others (observed with Hostinger's "hcdn") silently hang the connection instead. Rewriting
// Host to the upstream's own host is what a normal reverse proxy (nginx's $proxy_host, for example)
// does by default, and is the right behavior for the common case of one tenant, one upstream.
func newUpstreamProxy(target *url.URL) *httputil.ReverseProxy {
	proxy := httputil.NewSingleHostReverseProxy(target)
	defaultDirector := proxy.Director
	proxy.Director = func(request *http.Request) {
		defaultDirector(request)
		request.Host = target.Host
	}
	return proxy
}

func boolSetting(settings map[string]interface{}, key string) bool {
	if settings == nil {
		return false
	}
	value, ok := settings[key].(bool)
	return ok && value
}
