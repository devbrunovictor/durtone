package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// honeypotStrategy responds to a request isOWASPProbe flagged, instead of forwarding it to the real
// upstream. syntheticHoneypot (below) is the default and only one wired up on the shared,
// multi-tenant fleet: it fabricates the response in-process, so it needs no per-tenant isolated
// infra. dockerHoneypotManager (deception.go) implements the same interface for standalone/local
// use, where a Docker daemon is available, to prove the abstraction is actually swappable rather
// than aspirational. A future strategy backed by the Fly Machines API (one ephemeral VM per
// tenant - real isolation, unlike a shared container - would work on the managed fleet where
// Docker doesn't) can implement this same interface without any change to ServeHTTP.
//
// Contract: on success, Respond must have already written a status and body to writer, and
// statusCode must be exactly what was written (ServeHTTP only uses it for logging - it does not
// write anything itself). Returning a non-nil err means nothing was written yet; ServeHTTP writes
// a generic 503 in that case.
type honeypotStrategy interface {
	Respond(ctx context.Context, route *tenantRoute, request *http.Request, writer http.ResponseWriter) (statusCode int, err error)
	Close()
	// Healthy reports whether this honeypot strategy is actually able to answer a request right
	// now - used by the fleet heartbeat (routing.go) to report DurtShield's status alongside
	// DurtWall's own. syntheticHoneypot is in-process code with nothing separate to check; only
	// dockerHoneypotManager (deception.go) has real infra that can be down.
	Healthy(ctx context.Context) bool
}

// knownEndpoint is DurtShield's discovery data for one tenant (apps/api's `endpoints` table),
// synced into tenantRoute.knownEndpoints via the routing table poll (routing.go).
type knownEndpoint struct {
	method              string
	path                string
	documented          bool
	responseShape       map[string]string
	responseContentType string
	securityHeaders     map[string][]string
}

// syntheticHoneypot fabricates a plausible response instead of running anything. It uses the
// tenant's own discovered endpoints to answer with the same method/shape a scanner would expect
// from that tenant's real API, and reuses injectHoneytoken - the exact function real traffic goes
// through - so a "credential" harvested from the decoy is traceable exactly like a real one leaked
// through honeytokens.
type syntheticHoneypot struct{}

func newSyntheticHoneypot() *syntheticHoneypot {
	return &syntheticHoneypot{}
}

func (*syntheticHoneypot) Close() {}

// Always healthy: it's a pure function of the request and the tenant's known endpoints, no
// external dependency to be down independent of the DurtWall process itself being up.
func (*syntheticHoneypot) Healthy(context.Context) bool { return true }

func (*syntheticHoneypot) Respond(_ context.Context, route *tenantRoute, request *http.Request, writer http.ResponseWriter) (int, error) {
	// Static mode: the tenant's admin wrote this exact decoy by hand (dashboard "Decepção" tab) -
	// serve it verbatim instead of fabricating one. Falls through to dynamic if the tenant picked
	// static but never actually saved a template.
	if route != nil && route.honeypotMode == "static" && route.honeypotStaticTemplate != nil {
		return respondWithStaticTemplate(route, writer)
	}

	var match *knownEndpoint
	if route != nil {
		match = bestMatchingEndpoint(route.knownEndpoints, request.Method, request.URL.Path)
	}
	status := syntheticStatusCode(request.Method, match)
	body := syntheticBody(request, match)
	contentType := "application/json"
	if match != nil && match.responseContentType != "" {
		contentType = match.responseContentType
	}
	if injected, ok := injectHoneytoken(body, contentType, route); ok {
		body = injected
	}

	writer.Header().Set("Content-Type", contentType)
	// Mirror the real endpoint's security headers so a scanner can't tell the decoy apart from
	// the real API just by the response headers (e.g. a real API sends X-Content-Type-Options,
	// and a decoy that doesn't is an instant tell). Only headers that actually exist on the real
	// response are copied - never inventing headers the endpoint doesn't send.
	if match != nil && len(match.securityHeaders) > 0 {
		for _, name := range match.securityHeaders["present"] {
			writer.Header().Set(name, "1")
		}
	}
	writer.WriteHeader(status)
	_, err := writer.Write(body)
	return status, err
}

func respondWithStaticTemplate(route *tenantRoute, writer http.ResponseWriter) (int, error) {
	status := route.honeypotStaticTemplate.Status
	if status == 0 {
		status = http.StatusOK
	}
	body := []byte(route.honeypotStaticTemplate.Body)
	// injectHoneytoken only touches valid-JSON bodies; a non-JSON static template is still served
	// as-is, just without a honeytoken injected into it.
	if injected, ok := injectHoneytoken(body, "application/json", route); ok {
		body = injected
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, err := writer.Write(body)
	return status, err
}

// bestMatchingEndpoint picks the tenant's known endpoint that looks most like the scanned request:
// same method, and the same number of path segments, so e.g. a scan of /api/users/999999 lines up
// with a previously observed /api/users/17 even though the trailing value differs. When more than
// one candidate matches equally well, a documented endpoint wins over a shadow one - a shadow
// endpoint isn't a convincing decoy for "the app's real, known API".
func bestMatchingEndpoint(known []knownEndpoint, method, path string) *knownEndpoint {
	method = strings.ToUpper(method)
	depth := pathDepth(path)
	var best *knownEndpoint
	for i := range known {
		candidate := known[i]
		if !strings.EqualFold(candidate.method, method) || pathDepth(candidate.path) != depth {
			continue
		}
		if best == nil || (!best.documented && candidate.documented) {
			best = &candidate
		}
	}
	return best
}

func pathDepth(path string) int {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return 0
	}
	return len(strings.Split(trimmed, "/"))
}

func syntheticStatusCode(method string, match *knownEndpoint) int {
	if match != nil {
		return http.StatusOK
	}
	switch strings.ToUpper(method) {
	case http.MethodPost:
		return http.StatusCreated
	case http.MethodDelete:
		return http.StatusNoContent
	default:
		return http.StatusOK
	}
}

// syntheticBody builds the dynamic honeypot's fabricated JSON body. When the matched endpoint has
// a responseShape (field name -> JSON type, sampled from a real response by apps/api's discovery
// pipeline), it fills that skeleton with plausible fake values per type - the tenant's real field
// names, fake data. Otherwise (no shape sampled yet) it falls back to the generic path-derived
// {id,data} envelope this always used.
func syntheticBody(request *http.Request, match *knownEndpoint) []byte {
	segments := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
	resource, id := "resource", ""
	for i := len(segments) - 1; i >= 0; i-- {
		if segments[i] == "" {
			continue
		}
		if id == "" && looksLikeIdentifier(segments[i]) {
			id = segments[i]
			continue
		}
		resource = segments[i]
		break
	}

	var payload map[string]interface{}
	if match != nil && len(match.responseShape) > 0 {
		payload = fabricateFromShape(match.responseShape)
	} else {
		payload = map[string]interface{}{
			"id":   id,
			"data": map[string]interface{}{"id": id, "type": resource, "status": "ok"},
		}
	}
	if match != nil {
		payload["path"] = match.path
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return []byte(`{"status":"ok"}`)
	}
	return body
}

// fabricateFromShape fills a real field-name skeleton with plausible fake values by JSON type -
// never the real values, only the real field names/types (apps/api's endpoints.response_shape).
func fabricateFromShape(shape map[string]string) map[string]interface{} {
	result := make(map[string]interface{}, len(shape))
	for field, kind := range shape {
		switch kind {
		case "number":
			result[field] = 1
		case "boolean":
			result[field] = true
		case "array":
			result[field] = []interface{}{}
		case "object":
			result[field] = map[string]interface{}{}
		default: // "string" and anything unrecognized
			result[field] = "string"
		}
	}
	return result
}

// looksLikeIdentifier is a coarse heuristic for "this path segment is a value, not a resource
// name": mostly digits, or long enough to plausibly be a UUID/opaque token.
func looksLikeIdentifier(segment string) bool {
	if segment == "" {
		return false
	}
	if len(segment) >= 20 {
		return true
	}
	digits := 0
	for _, r := range segment {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return digits*2 >= len(segment)
}
