package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

// honeytokenHeader is the fixed "header" segment of the fake JWT-shaped bait token
// (base64url of {"alg":"none"}) - kept constant across tenants so the token still looks like a
// real (if unsigned) JWT to whatever's scraping it.
const honeytokenHeader = "eyJhbGciOiJub25lIn0"

// honeytokenValueFor builds a per-tenant bait token: the middle "payload" segment is base64url of
// {"tid":"<tenantID>"}, so a callback (apps/api's POST /api/v1/honeytokens/callback) can decode
// which tenant's decoy fired and alert the right webhook - a single hardcoded token value could
// never be traced back to a tenant at all. This is the fallback shape, used when the tenant's
// shapeProfile hasn't observed any real traffic yet - see honeytokenValueForRoute.
func honeytokenValueFor(tenantID string) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"tid":%q}`, tenantID)))
	return honeytokenHeader + "." + payload + ".invalid"
}

// responseCapture wraps the real ResponseWriter: it forwards every byte to the client while
// also capturing the status, Content-Type, security headers present/missing, and (for small
// JSON bodies) the top-level field→type shape. The normal proxy path routes through it so
// DurtShield learns what endpoints actually look like - the honeypot then mirrors the real
// shape instead of returning a generic decoy.
type responseCapture struct {
	http.ResponseWriter
	status      int
	body        []byte
	overLimit   bool
	shapeLimit  int
	contentType string
	header      http.Header
}

const defaultShapeLimit = 64 * 1024 // only buffer small JSON bodies for shape extraction

// securityHeaderNames are the response security headers a well-configured API should send.
// Logging which are present/missing per endpoint lets DurtShield surface configuration gaps
// without buffering bodies.
var securityHeaderNames = []string{
	"X-Frame-Options",
	"Content-Security-Policy",
	"Strict-Transport-Security",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

func newResponseCapture(writer http.ResponseWriter) *responseCapture {
	return &responseCapture{ResponseWriter: writer, header: make(http.Header), shapeLimit: defaultShapeLimit}
}

func (c *responseCapture) Header() http.Header { return c.header }

func (c *responseCapture) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *responseCapture) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	if c.contentType == "" {
		c.contentType = c.header.Get("Content-Type")
		if c.contentType == "" {
			c.contentType = c.ResponseWriter.Header().Get("Content-Type")
		}
	}
	// Only buffer up to the shape limit; past it we stop sampling (the real body still flows to
	// the client via the embedded writer - this is a capture, not a proxy replacement).
	if !c.overLimit && len(c.body)+len(b) <= c.shapeLimit {
		c.body = append(c.body, b...)
	} else {
		c.overLimit = true
	}
	return c.ResponseWriter.Write(b)
}

// responseShape extracts the top-level field→type map from a captured JSON body, if the body is
// small enough and valid JSON. Returns nil otherwise (non-JSON, oversized, or unparseable).
func (c *responseCapture) responseShape() map[string]string {
	if c.overLimit || len(c.body) == 0 || !json.Valid(c.body) {
		return nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(c.body, &doc); err != nil {
		return nil
	}
	shape := make(map[string]string, len(doc))
	for key, raw := range doc {
		shape[key] = jsonShapeType(raw)
	}
	return shape
}

// jsonShapeType maps a raw JSON value to its coarse type for the endpoint's response_shape.
func jsonShapeType(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == 0 {
		return "string"
	}
	switch trimmed[0] {
	case '{':
		return "object"
	case '[':
		return "array"
	case '"':
		return "string"
	case 't', 'f':
		return "boolean"
	default:
		return "number"
	}
}

// securityHeadersReport returns the present and missing security headers for this response.
func (c *responseCapture) securityHeadersReport() map[string][]string {
	present := []string{}
	missing := []string{}
	for _, name := range securityHeaderNames {
		found := false
		for key := range c.header {
			if strings.EqualFold(key, name) {
				found = true
				break
			}
		}
		if found {
			present = append(present, name)
		} else {
			missing = append(missing, name)
		}
	}
	return map[string][]string{"present": present, "missing": missing}
}

// honeytokenValueForRoute prefers a bait token shaped like the tenant's own real credentials
// (route.shapeProfile, built from legitimate traffic - see shape.go) over the fixed generic
// fake-JWT shape. Falls back to honeytokenValueFor whenever no real shape has been observed yet
// (fresh tenant, or an instance that just restarted/scaled and hasn't seen traffic - self-heals
// as it does).
func honeytokenValueForRoute(route *tenantRoute) string {
	if route == nil {
		return honeytokenValueFor("")
	}
	if route.shapeProfile != nil {
		if signature, ok := route.shapeProfile.best(); ok {
			return generateShapedToken(signature, route.tenantID)
		}
	}
	return honeytokenValueFor(route.tenantID)
}

// isOWASPProbe is DurtOne's signal for "this request is probing for a vulnerability class from the
// OWASP Top Ten" - every marker maps to a specific category, not a generic scanner heuristic:
//   - /admin, /wp-login, /phpmyadmin, /server-status -> A01 Broken Access Control (probing for an
//     exposed admin surface that shouldn't be reachable)
//   - /.env, /.git, /backup -> A05 Security Misconfiguration (probing for exposed config/VCS/backup
//     files that leak secrets or source)
//   - ../, /etc/passwd -> A01/A03 Path Traversal (probing to escape the intended file scope)
//
// A hit routes the request to the honeypot (main.go's ServeHTTP) AND marks the source IP as
// malicious (pendingBlockedIPs) - this is the one place both of those decisions are made, on
// purpose, so "sent to the honeypot" and "IP marked malicious based on OWASP Top Ten" never drift
// out of sync with each other.
// Markers split into two groups after a real false positive found testing against OWASP Juice
// Shop: a probe for a traditional exposed admin panel always sits at the WEB ROOT (/admin,
// /wp-login, /phpmyadmin, /server-status, /backup), but a modern REST API commonly nests an
// "admin" NAMESPACE deep in its own path (Juice Shop's own `/rest/admin/application-configuration`,
// called on every page load) - a raw substring match flagged that as a probe and, worse, marked
// the requester's IP as malicious for it. Restricting these markers to the path's first segment
// fixes that without an app-specific allowlist, which wouldn't generalize across DurtWall's many
// tenants, each with an unrelated URL structure.
var topLevelProbeMarkers = []string{"/admin", "/backup", "/wp-login", "/phpmyadmin", "/server-status"}

// Dotfile markers stay a match anywhere in the path - a legitimate REST resource is never
// literally named ".env" or ".git" at any nesting depth, unlike "admin" (a common namespace word).
var anywhereProbeMarkers = []string{"/.env", "/.git"}

// Traversal markers are attack techniques, not namespace words, so nesting depth doesn't matter -
// plain substring checks are fine and intentionally don't need to distinguish nesting depth.
var traversalProbeMarkers = []string{"../", "/etc/passwd"}

// isOWASPProbe checks the marker heuristics above the tenant's own probeWhitelist (dashboard WAF
// "Decepção" tab, configs.probe_whitelist) - a customer-configured escape hatch for a legitimate
// path that happens to match a marker, without needing DurtWall to guess every real-world app's
// URL conventions. Checked first so a whitelisted path never touches the marker logic at all.
func isOWASPProbe(request *http.Request, probeWhitelist []string) bool {
	path := strings.ToLower(request.URL.Path)
	if matchesAnyPathPattern(path, probeWhitelist) {
		return false
	}

	for _, marker := range topLevelProbeMarkers {
		if path == marker || strings.HasPrefix(path, marker+"/") {
			return true
		}
	}
	for _, marker := range anywhereProbeMarkers {
		if strings.Contains(path, marker) {
			return true
		}
	}
	for _, marker := range traversalProbeMarkers {
		if strings.Contains(path, marker) {
			return true
		}
	}
	return false
}

// dockerHoneypotManager implements honeypotStrategy (see honeypot.go) by proxying to a real,
// isolated container - only viable where a local Docker daemon exists (standalone/local use, not
// the shared multi-tenant fleet; see honeypot.go for why).
type dockerHoneypotManager struct {
	client *client.Client
	image  string
	port   int
	mu     sync.Mutex
	url    string
	stop   func()
}

func newDockerHoneypotManager(config Config) (*dockerHoneypotManager, error) {
	dockerClient, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, err
	}
	return &dockerHoneypotManager{client: dockerClient, image: config.HoneypotImage, port: config.HoneypotPort}, nil
}

func (manager *dockerHoneypotManager) Start(ctx context.Context) (string, func(), error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.url != "" {
		return manager.url, manager.stop, nil
	}
	port, err := network.ParsePort("80/tcp")
	if err != nil {
		return "", nil, err
	}
	pull, err := manager.client.ImagePull(ctx, manager.image, client.ImagePullOptions{})
	if err != nil {
		return "", nil, err
	}
	_, _ = io.Copy(io.Discard, pull)
	_ = pull.Close()
	created, err := manager.client.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config:     &container.Config{Image: manager.image, ExposedPorts: network.PortSet{port: struct{}{}}},
		HostConfig: &container.HostConfig{PortBindings: network.PortMap{port: []network.PortBinding{{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: fmt.Sprintf("%d", manager.port)}}}},
		Name:       "durtone-honeypot",
	})
	if err != nil {
		return "", nil, err
	}
	if _, err := manager.client.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
		return "", nil, err
	}
	manager.url = (&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", manager.port)}).String()
	manager.stop = func() {
		_, _ = manager.client.ContainerStop(context.Background(), created.ID, client.ContainerStopOptions{})
		_, _ = manager.client.ContainerRemove(context.Background(), created.ID, client.ContainerRemoveOptions{Force: true})
	}
	if err := waitForHoneypot(ctx, manager.url); err != nil {
		manager.stop()
		manager.url, manager.stop = "", nil
		return "", nil, err
	}
	return manager.url, manager.stop, nil
}

func (manager *dockerHoneypotManager) Respond(ctx context.Context, _ *tenantRoute, request *http.Request, writer http.ResponseWriter) (int, error) {
	honeypotURL, _, err := manager.Start(ctx)
	if err != nil {
		return 0, err
	}
	statusWriter := &responseStatusWriter{ResponseWriter: writer}
	if err := proxyToURL(honeypotURL, request, statusWriter); err != nil {
		return 0, err
	}
	return statusWriter.status(), nil
}

// Healthy reports true if the honeypot container was never needed yet (no scanner traffic seen -
// nothing to be broken), or if it's running and answering. Only reports false when a container
// was started at some point and has since stopped responding.
func (manager *dockerHoneypotManager) Healthy(ctx context.Context) bool {
	manager.mu.Lock()
	target := manager.url
	manager.mu.Unlock()
	if target == "" {
		return true
	}
	client := &http.Client{Timeout: 2 * time.Second}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	return response.StatusCode < http.StatusInternalServerError
}

func (manager *dockerHoneypotManager) Close() {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.stop != nil {
		manager.stop()
		manager.url, manager.stop = "", nil
	}
}

func waitForHoneypot(ctx context.Context, target string) error {
	client := &http.Client{Timeout: 2 * time.Second}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err == nil {
			response, requestErr := client.Do(request)
			if requestErr == nil {
				_ = response.Body.Close()
				if response.StatusCode < http.StatusInternalServerError {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func injectHoneytoken(body []byte, contentType string, route *tenantRoute) ([]byte, bool) {
	if !strings.Contains(strings.ToLower(contentType), "application/json") {
		return body, false
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(body, &document); err != nil {
		return body, false
	}
	token, _ := json.Marshal(honeytokenValueForRoute(route))
	document["durtone_honeytoken"] = token
	result, err := json.Marshal(document)
	if err != nil {
		return body, false
	}
	return result, true
}

type bufferedResponseWriter struct {
	header http.Header
	status int
	body   []byte
}

// maxHoneypotBodySize limita o buffer de respostas do honeypot para evitar OOM
// com endpoints de download ou streaming. Respostas maiores são truncadas.
const maxHoneypotBodySize = 1 * 1024 * 1024 // 1 MB

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{header: make(http.Header)}
}
func (writer *bufferedResponseWriter) Header() http.Header { return writer.header }
func (writer *bufferedResponseWriter) WriteHeader(status int) {
	if writer.status == 0 {
		writer.status = status
	}
}
func (writer *bufferedResponseWriter) Write(body []byte) (int, error) {
	if writer.status == 0 {
		writer.status = http.StatusOK
	}
	// Limita o tamanho do buffer para evitar OOM
	remaining := maxHoneypotBodySize - len(writer.body)
	if remaining <= 0 {
		return len(body), nil // descarta corpo extra
	}
	if len(body) > remaining {
		body = body[:remaining]
	}
	writer.body = append(writer.body, body...)
	return len(body), nil
}
func (writer *bufferedResponseWriter) flushTo(target http.ResponseWriter) {
	for key, values := range writer.header {
		target.Header()[key] = values
	}
	if writer.status == 0 {
		writer.status = http.StatusOK
	}
	target.WriteHeader(writer.status)
	_, _ = target.Write(writer.body)
}

// proxyToURL builds its own one-off reverse proxy directed at target, rather than reusing the
// tenant's real-upstream proxy with a rewritten request: httputil.NewSingleHostReverseProxy's
// Director always forces the request back to the proxy's own configured target, so cloning the
// request with a different URL (the previous approach) would have silently been overridden back
// to the tenant's real upstream instead of the honeypot.
func proxyToURL(target string, request *http.Request, writer http.ResponseWriter) error {
	parsed, err := url.Parse(target)
	if err != nil {
		return err
	}
	httputil.NewSingleHostReverseProxy(parsed).ServeHTTP(writer, request)
	return nil
}
