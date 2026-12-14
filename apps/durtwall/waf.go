package main

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"sort"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

type wafEngine struct {
	waf            coraza.WAF
	requestBodyMax int64
}

type normalizedFS struct{ fs.FS }

func (filesystem normalizedFS) Open(name string) (fs.File, error) {
	return filesystem.FS.Open(strings.ReplaceAll(name, "\\", "/"))
}

// baseDirectives builds the SecLang directive set every tenant gets: the full OWASP CRS, the
// process-level rules.conf file (if configured), and DurtWall's own hand-written detections.
// Tenant custom rules (see newTenantWAF) are always appended on top of this, never in place of it.
//
// NOTE: we deliberately do NOT `Include @coraza.conf-recommended`. That file enables the JSON
// request body processor (good) but also ships rule 200002 which denies ANY request whose body
// fails to parse (REQBODY_ERROR) with 400 - in the real runtime this fired on valid JSON POSTs,
// breaking all JSON traffic. Instead we enable the pieces we need manually below, and let
// DurtWall's own rule 100030 handle genuine body-processor errors.
func baseDirectives(config Config) (string, error) {
	directives := `SecRuleEngine On
SecRequestBodyAccess On
Include @crs-setup.conf.example

# --- Enable Coraza's JSON request body processor (the CRS never activates it implicitly) ---
# Mirrors the rules from @coraza.conf-recommended (ids 200001/200006) but with DurtWall-scoped
# IDs so nothing here can conflict with CRS rule ids, and so JSON fields reach ARGS as
# json.* entries inspected by every ARGS-based rule below. REQUEST_BODY stays available for
# bodies no processor handles.
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:100040,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "^application/[a-z0-9.-]+[+]json" "id:100041,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"

# --- DurtWall hand-written detections (defense in depth, evaluated before CRS) ---
# Note rules 100040/100041 enable the JSON body processor, so JSON fields reach ARGS as
# json.* entries and every ARGS-based rule below inspects them. REQUEST_BODY is an extra
# target for bodies no processor handles (e.g. a non-standard content type with a payload).
SecRule ARGS|ARGS_NAMES|REQUEST_BODY "@rx (?i)(union[[:space:]]+select|select[[:space:]]+.*from|or[[:space:]]+['\"]?1['\"]?[[:space:]]*=[[:space:]]*['\"]?1|<script|javascript:)" "id:100001,phase:2,deny,status:403,msg:'DurtWall SQLi/XSS detection',t:none,t:urlDecodeUni,t:htmlEntityDecode,t:removeNulls,t:lowercase,t:replaceComments,t:compressWhitespace,multiMatch"
SecRule REQUEST_URI|ARGS "@rx (?i)(\.\.(/|\\)|\.\.%2f|\.\.%5c|%2e%2e|%252e%252e|/etc/passwd|/\.git/|/\.env)" "id:100002,phase:2,deny,status:403,msg:'DurtWall path traversal detection',t:none,t:urlDecodeUni,t:removeNulls,t:lowercase,multiMatch"

# --- DurtWall libinjection-based SQLi/XSS (same operators the CRS itself uses) ---
SecRule ARGS|ARGS_NAMES|REQUEST_BODY "@detectSQLi" "id:100010,phase:2,deny,status:403,msg:'DurtWall SQLi detection (libinjection)',t:none,t:urlDecodeUni,t:htmlEntityDecode,t:removeNulls,t:lowercase,t:compressWhitespace"
SecRule ARGS|ARGS_NAMES|REQUEST_BODY "@detectXSS" "id:100011,phase:2,deny,status:403,msg:'DurtWall XSS detection (libinjection)',t:none,t:urlDecodeUni,t:htmlEntityDecode,t:removeNulls,t:lowercase,t:compressWhitespace"

# --- DurtWall SQLi evasion (time-based, hex literals, comments) ---
SecRule ARGS|ARGS_NAMES|REQUEST_BODY "@rx (?i)(sleep\s*\(|benchmark\s*\(|waitfor\s+delay|pg_sleep\s*\(|char\s*\(|nchar\s*\(|convert\s*\(|cast\s*\(|exec\s*\(|xp_cmdshell|0x[0-9a-f]{4,}|/\*.*\*/|--[[:space:]]*$)" "id:100012,phase:2,deny,status:403,msg:'DurtWall SQLi evasion detection',t:none,t:urlDecodeUni,t:htmlEntityDecode,t:removeNulls,t:lowercase,t:replaceComments,t:compressWhitespace,multiMatch"

# --- DurtWall XSS evasion (event handlers, JS sinks, entities) ---
SecRule ARGS|ARGS_NAMES|REQUEST_BODY "@rx (?i)([\s\"'>]on[a-z]+\s*=|javascript:|vbscript:|data:text/html|eval\s*\(|fromcharcode|document\.cookie|document\.write|expression\s*\(|&#x?[0-9a-f]{2,};)" "id:100013,phase:2,deny,status:403,msg:'DurtWall XSS evasion detection',t:none,t:urlDecodeUni,t:htmlEntityDecode,t:removeNulls,t:lowercase,t:replaceComments,t:compressWhitespace,multiMatch"

# --- DurtWall request body parsing failure (impedance mismatch bypass) ---
SecRule REQBODY_PROCESSOR_ERROR "@eq 1" "id:100030,phase:2,deny,status:400,msg:'DurtWall request body parsing error'"`
	rules, err := fs.Glob(coreruleset.FS, "@owasp_crs/*.conf")
	if err != nil {
		return "", fmt.Errorf("discover CRS rules: %w", err)
	}
	sort.Strings(rules)
	for _, rule := range rules {
		directives += fmt.Sprintf("\nInclude %s", rule)
	}
	if config.RulesFile != "" {
		if data, err := os.ReadFile(config.RulesFile); err == nil {
			directives += "\n" + string(data)
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	return directives, nil
}

func compileWAF(config Config, directives string) (*wafEngine, error) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRequestBodyAccess().WithRequestBodyLimit(int(config.RequestBodyMax)).WithRootFS(normalizedFS{FS: coreruleset.FS}).WithDirectives(directives))
	if err != nil {
		return nil, fmt.Errorf("create Coraza WAF: %w", err)
	}
	return &wafEngine{waf: waf, requestBodyMax: config.RequestBodyMax}, nil
}

func newWAF(config Config) (*wafEngine, error) {
	directives, err := baseDirectives(config)
	if err != nil {
		return nil, err
	}
	return compileWAF(config, directives)
}

// newTenantWAF compiles the same base ruleset as newWAF plus one tenant's own SecLang rules
// appended after it - additive only, so a tenant's custom rules can never disable the baseline
// CRS protection every tenant gets, only add their own detections on top.
func newTenantWAF(config Config, customRules string) (*wafEngine, error) {
	directives, err := baseDirectives(config)
	if err != nil {
		return nil, err
	}
	return compileWAF(config, directives+"\n"+customRules)
}

func (engine *wafEngine) inspect(request *http.Request) (*types.Interruption, error) {
	transaction := engine.waf.NewTransaction()
	defer transaction.Close()
	transaction.ProcessConnection(clientKey(request), 0, request.Host, 0)
	transaction.ProcessURI(request.URL.RequestURI(), request.Method, request.Proto)
	// Go's http.Request stores the Host header value in request.Host, not in
	// request.Header (Go removes it from Header per RFC 7230). Without this, Coraza
	// never sees the Host header and CRS rule 920280 ("Request Missing a Host Header")
	// would fire with severity CRITICAL on every request, blocking all traffic.
	transaction.AddRequestHeader("Host", request.Host)
	for name, values := range request.Header {
		for _, value := range values {
			transaction.AddRequestHeader(name, value)
		}
	}
	if interruption := transaction.ProcessRequestHeaders(); interruption != nil {
		return interruption, nil
	}
	if request.Body != nil {
		body, err := io.ReadAll(io.LimitReader(request.Body, engine.requestBodyMax+1))
		if err != nil {
			return nil, err
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		if int64(len(body)) > engine.requestBodyMax {
			return nil, fmt.Errorf("request body exceeds configured limit")
		}
		if _, _, err := transaction.WriteRequestBody(body); err != nil {
			return nil, err
		}
	}
	interruption, err := transaction.ProcessRequestBody()
	return interruption, err
}
