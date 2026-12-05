// static_analysis_test.go
// Walks all Go source files and checks that any literal string keys in
// audit.Event{Extra: map[string]any{...}} struct field initializers are
// present in the SafeLogFields allowlist for at least one action.
//
// This is a best-effort static check over literal map keys inside `Extra:`
// field values only. Computed string keys and keys starting with "_" are
// exempt from the check.
package fields_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/audit/fields"
)

// TestNoUnallowlistedExtraKeys walks Go source files under the repo root and
// verifies that any literal string keys in `Extra: map[string]any{...}` struct
// field initializers are present in the SafeLogFields allowlist.
func TestNoUnallowlistedExtraKeys(t *testing.T) {
	root, err := findModuleRoot()
	if err != nil {
		t.Skipf("cannot find module root: %v", err)
	}

	// Collect all allowed keys across all actions by calling Redact with
	// test values and recording which pass through unchanged.
	allAllowedKeys := map[string]bool{fields.UIDKey: true}
	for _, action := range fields.AllActions() {
		testExtra := map[string]any{
			"version": 1, "backend": "file", "key_term": 1, "prefix": "x",
			"count": 1, "result": "ok", "new_term": 1, "old_term": 1,
			"algorithm": "xchacha20-poly1305", "kek_type": "passphrase",
			"old_kek_type": "passphrase", "new_kek_type": "keychain",
			"term": 1, "token_type": "jwt", "ttl": 300, "policy_id": "p1",
			"recipient_hmac": "abc", "delegate_type": "viewer",
			// broker keys (actor/session IDs HMAC-hashed).
			"provider": "openai", "exchange_strategy": "oauth_refresh",
			"actor_hmac": "aabbcc", "session_id_hmac": "ddeeff",
			"namespace": "default", "capability": "chat",
			"ttl_seconds": int64(3600), "cache_age_seconds": int64(60),
			"ttl_remaining_seconds": int64(3540), "scopes_count": 0,
			// broker.direct_run_* keys.
			"sandbox_profile": "default", "masking_profile_applied": "basic",
			"budget_remaining": "50/100", "ttl_seconds_used": int64(10),
			"allowed_hosts_count": 3,
			"connection":          "tcp", "runtime_requested": "direct_run",
			"llm_session_signal": true, "blocked_by": "llm_session_gate",
			// gateway_call keys (proxy deny audit).
			"reason": "ssrf_denied", "host": "api.example.com", "error": "capability_mismatch",
			"streamed": true, "bytes_sent": int64(10),
			// proxy lifecycle keys (proxy.started / proxy.stopped).
			"port": 8888, "pid": os.Getpid(),
			// placeholder proxy keys.
			"field": "secret_key", "where": "header", "hosts": "api.example.com", "substitutions": 1,
			// audit_rotate cross-file chain continuity keys.
			"rotated_to": "/path/to/log.1", "rotated_from": "/path/to/log.1",
			"prev_file_hmac": "abcdef0123456789",
			// child-env hygiene keys.
			"runtime":       "gateway",
			"stripped_vars": "KEYLATCH_BACKEND", "clean_env": false,
			"preserved_vars": "PATH,HOME", "stripped_count": 5,
			// sandbox action keys.
			"executable":        "/usr/bin/myapp",
			"executable_sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
			"expected":          "aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000",
			"actual":            "bbbb1111bbbb1111bbbb1111bbbb1111bbbb1111bbbb1111bbbb1111bbbb1111",
			"denied_paths":      "/home/user/.keylatch",
			// broker dry-run and token revocation keys.
			"command":                       "node x.js",
			"policy_decision":               "allow",
			"token_id":                      "tok_abc123",
			"timestamp":                     "2026-05-18T00:00:00Z",
			"provider_revocation_attempted": false,
			"provider_revocation_succeeded": false,
			// mint keys.
			"repository":  "octo/repo",
			"permissions": "contents=write,metadata=read",
			"scope":       "read",
			"expires_at":  "2026-10-07T13:00:00Z",
			"caller_kind": "service",
			// brokered-action event keys.
			"decision": "allowed", "exit": 0, "duration_ms": int64(12),
			"action": "list-models", "status": 200, "signals": "claude_code",
			"destination_kind": "file", "rule": "exfiltration", "change": "allow",
			"actor": "agent", "before": "none", "after": "allow",
			"operation": "backup", "method": "tty", "digest": "abcdef0123456789",
			// contained-run keys.
			"run_id": "0123456789abcdef", "files": 2,
			// egress session keys.
			"denied": 1, "intercepted": 1, "bytes_in": int64(1), "bytes_out": int64(1),
			"allow": "registry.npmjs.org", "added": "registry.npmjs.org", "removed": "example.com", "closed": 1,
			// protocol adapter connection keys.
			"adapter": "postgres", "connections": 1,
			// service release keys.
			"unit": "app.service",
			// Sync destination identifiers and approved-request digest, never values.
			"target": "web", "environment": "production", "name": "DATABASE_URL",
			"presence": "0123456789abcdef", "retirement_scope": "backend",
			// Gateway token issue: capability names and the HMAC'd token accessor.
			"capabilities": "chat", "accessor": "0123456789abcdef0123456789abcdef",
		}
		salt := []byte("allowlist-discovery")
		out := fields.Redact(salt, action, testExtra)
		for k, outV := range out {
			if inV, ok := testExtra[k]; ok && outV == inV {
				allAllowedKeys[k] = true
			}
		}
	}

	var violations []string

	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			base := d.Name()
			if base == "vendor" || base == "testdata" || base == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return nil
		}

		// Walk the AST looking for KeyValueExpr where Key.Name == "Extra"
		// and Value is a map[string]any composite literal.
		ast.Inspect(f, func(n ast.Node) bool {
			kve, ok := n.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			keyIdent, ok := kve.Key.(*ast.Ident)
			if !ok || keyIdent.Name != "Extra" {
				return true
			}
			cl, ok := kve.Value.(*ast.CompositeLit)
			if !ok {
				return true
			}
			mt, ok := cl.Type.(*ast.MapType)
			if !ok {
				return true
			}
			if ident, ok := mt.Key.(*ast.Ident); !ok || ident.Name != "string" {
				return true
			}

			for _, elt := range cl.Elts {
				kvElt, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				lit, ok := kvElt.Key.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				key := strings.Trim(lit.Value, `"'`)
				// Keys starting with "_" are test/debug keys that are intentionally
				// not in the allowlist; Redact will HMAC them.
				if strings.HasPrefix(key, "_") {
					continue
				}
				if !allAllowedKeys[key] {
					pos := fset.Position(kvElt.Pos())
					violations = append(violations,
						pos.String()+": Extra key \""+key+"\" not in SafeLogFields allowlist")
				}
			}
			return true
		})
		return nil
	})

	for _, v := range violations {
		t.Errorf("%s", v)
	}
}

// findModuleRoot walks up from the current working directory to find go.mod.
func findModuleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", os.ErrNotExist
		}
		dir = parent
	}
}
