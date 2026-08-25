package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
)

// shapeSignature is what DurtWall learns about the FORMAT of a real credential it saw pass
// through on legitimate traffic - never the value itself. Used to generate honeytokens that look
// like the tenant's actual tokens instead of a generic fake JWT, without ever storing or logging
// a real captured value: classifyShape takes the raw string by value and returns only these
// derived scalars, so the value itself never escapes that one function call.
type shapeSignature struct {
	seen     bool
	segments int    // number of "."-separated parts, e.g. 3 for a JWT
	charset  string // "hex" | "alnum" | "base64url" | "mixed"
	length   int    // length of the value after stripping any detected scheme/literal prefix
	prefix   string // stable literal prefix if one was detected, e.g. "Bearer " or "sk_live_"
}

var literalPrefixPattern = regexp.MustCompile(`^[A-Za-z]+(?:_[A-Za-z]+)*_`)

// classifyShape derives a shapeSignature from a real header value. The raw value is a local
// parameter that goes out of scope when this function returns - nothing here assigns it to any
// field, log line, or error message.
func classifyShape(value string) shapeSignature {
	value = strings.TrimSpace(value)
	if value == "" {
		return shapeSignature{}
	}
	prefix := ""
	body := value
	if scheme, rest, ok := stripAuthScheme(body); ok {
		prefix, body = scheme, rest
	}
	if literal := literalPrefixPattern.FindString(body); literal != "" {
		prefix += literal
		body = body[len(literal):]
	}
	segments := 1
	if strings.Contains(body, ".") {
		segments = strings.Count(body, ".") + 1
	}
	return shapeSignature{seen: true, segments: segments, charset: detectCharset(body), length: len(body), prefix: prefix}
}

func stripAuthScheme(value string) (scheme, rest string, ok bool) {
	idx := strings.IndexByte(value, ' ')
	if idx <= 0 || idx > 16 {
		return "", value, false
	}
	candidate := strings.ToLower(value[:idx])
	if candidate != "bearer" && candidate != "token" && candidate != "apikey" {
		return "", value, false
	}
	return value[:idx+1], value[idx+1:], true
}

// detectCharset checks the most specific charset first (hex is a subset of alnum, which is a
// subset of base64url) so e.g. an all-hex value is reported as "hex", not the looser "base64url".
func detectCharset(value string) string {
	isHex, isAlnum, isBase64URL := true, true, true
	for _, r := range value {
		if !isHexRune(r) {
			isHex = false
		}
		if !isAlnumRune(r) {
			isAlnum = false
		}
		if !isAlnumRune(r) && r != '-' && r != '_' {
			isBase64URL = false
		}
	}
	switch {
	case isHex:
		return "hex"
	case isAlnum:
		return "alnum"
	case isBase64URL:
		return "base64url"
	default:
		return "mixed"
	}
}

func isHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}
func isAlnumRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

type shapeKind int

const (
	shapeKindAuthorization shapeKind = iota
	shapeKindApiKey
	shapeKindCookie
)

// shapeProfile is one tenant's running picture of what its real credentials look like, built from
// legitimate (non-honeypot, non-blocked) traffic only. It must live on proxyServer, keyed by
// tenant ID (see proxyServer.shapeProfileFor) - NOT on tenantRoute, which is rebuilt from scratch
// on every 15s routing-table poll and would lose all history if the profile lived there.
type shapeProfile struct {
	mu            sync.Mutex
	authorization shapeSignature
	apiKey        shapeSignature
	cookie        shapeSignature
}

func (profile *shapeProfile) observe(kind shapeKind, value string) {
	signature := classifyShape(value)
	if !signature.seen {
		return
	}
	profile.mu.Lock()
	defer profile.mu.Unlock()
	switch kind {
	case shapeKindAuthorization:
		profile.authorization = signature
	case shapeKindApiKey:
		profile.apiKey = signature
	case shapeKindCookie:
		profile.cookie = signature
	}
}

// best picks the signature to imitate for a honeytoken, preferring Authorization (the most common
// auth mechanism) over an API key over a cookie. Returns ok=false if nothing has been observed yet
// (fresh tenant, or a just-restarted/scaled instance) - the caller falls back to the fixed fake-JWT
// shape in that case, which self-heals once real traffic is observed.
func (profile *shapeProfile) best() (shapeSignature, bool) {
	profile.mu.Lock()
	defer profile.mu.Unlock()
	for _, candidate := range []shapeSignature{profile.authorization, profile.apiKey, profile.cookie} {
		if candidate.seen {
			return candidate, true
		}
	}
	return shapeSignature{}, false
}

// generateShapedToken builds a random value matching an observed shape, embedding the tenant ID
// decodably in one segment when the shape looks JWT-like (2+ base64url segments) so the existing
// callback decode (apps/api's decodeHoneytokenTenantId) needs no change for that common case.
// Callers that can't decode a non-JWT-shaped honeytoken back to a tenant still get tenant
// attribution from the callback's source metadata/audit trail - this only affects which tenant a
// specific decoy VALUE traces back to via the fast path, not whether the hit is alerted at all.
func generateShapedToken(signature shapeSignature, tenantID string) string {
	segments := signature.segments
	if segments < 1 {
		segments = 1
	}
	perSegment := (signature.length - len(signature.prefix)) / segments
	if perSegment < 4 {
		perSegment = 8
	}
	parts := make([]string, segments)
	for i := range parts {
		parts[i] = randomStringForCharset(signature.charset, perSegment)
	}
	if segments >= 2 && signature.charset == "base64url" {
		parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"tid":"` + tenantID + `"}`))
	}
	return signature.prefix + strings.Join(parts, ".")
}

func randomStringForCharset(charset string, length int) string {
	if length < 1 {
		length = 1
	}
	raw := make([]byte, length)
	_, _ = rand.Read(raw)
	switch charset {
	case "hex":
		return hex.EncodeToString(raw)[:length]
	case "base64url":
		// base64 encoding always expands (ceil(n*4/3) >= n), so slicing to `length` is always safe.
		return base64.RawURLEncoding.EncodeToString(raw)[:length]
	default: // "alnum" and unrecognized ("mixed") both fall back to a safe alphanumeric decoy
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
		out := make([]byte, length)
		for i, b := range raw {
			out[i] = alphabet[int(b)%len(alphabet)]
		}
		return string(out)
	}
}
