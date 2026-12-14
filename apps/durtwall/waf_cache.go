package main

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
)

// wafCache compiles one *wafEngine per distinct custom-rules text, keyed by a hash of that text
// rather than by tenant ID - tenants who happen to submit identical rules share a compiled
// engine, and editing a tenant's rules naturally invalidates the old entry (new hash) with no
// explicit cache-bust needed. Compiling a Coraza WAF re-parses the entire CRS, so this avoids
// redoing that on every 15s routing-table poll for tenants whose rules haven't changed since the
// last one. Entries are never evicted - at the tenant counts an MVP like this runs at, the number
// of distinct rule sets in play at once is small enough that this is a non-issue in practice.
type wafCache struct {
	mu      sync.Mutex
	engines map[string]*wafEngine
}

func newWAFCache() *wafCache {
	return &wafCache{engines: make(map[string]*wafEngine)}
}

func hashRules(customRules string) string {
	sum := sha256.Sum256([]byte(customRules))
	return hex.EncodeToString(sum[:])
}

// get returns the compiled engine for this custom-rules text, compiling and caching it on first
// use. A compile failure is never cached (the tenant might fix the text and the next poll should
// try again) - the caller is expected to fall back to the shared base engine and report the
// error back to the control plane.
//
// O lock é mantido durante a compilação para evitar que duas requests concorrentes
// compilem o mesmo engine duplicadamente (race condition).
func (cache *wafCache) get(config Config, customRules string) (*wafEngine, error) {
	key := hashRules(customRules)
	cache.mu.Lock()
	defer cache.mu.Unlock()

	if engine, ok := cache.engines[key]; ok {
		return engine, nil
	}

	engine, err := newTenantWAF(config, customRules)
	if err != nil {
		return nil, err
	}
	cache.engines[key] = engine
	return engine, nil
}
