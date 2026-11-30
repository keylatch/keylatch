package cli

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
)

// A document that lists only the gateway runtime must allow `call` and the
// MCP proxy: both name the gateway runtime, as the gateway handler does.
func TestGatewayPolicyRequestMatchesGatewayOnlyPolicy(t *testing.T) {
	dir := t.TempDir()
	e := &enforce.Enforcer{
		PolicyPath: filepath.Join(dir, "policy.json"),
		PolicyDir:  filepath.Join(dir, "policy.d"),
		GrantPath:  filepath.Join(dir, "grants.json"),
	}
	doc, err := connpolicy.Parse([]byte(`{"schema_version": 2, "connection": "openrouter", "max_ttl": "10m",
  "callers": {"agent": {"allow": true, "runtimes": ["gateway"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := (connpolicy.Store{Dir: e.PolicyDir}).Replace(map[string]connpolicy.Document{"openrouter": doc}); err != nil {
		t.Fatal(err)
	}

	for name, req := range map[string]enforce.Request{
		"call":      gatewayPolicyRequest("openrouter", "default", callAction, callerkind.Agent, ""),
		"mcp proxy": gatewayPolicyRequest("openrouter", "default", "", callerkind.Agent, ""),
	} {
		if req.Runtime != "gateway" {
			t.Fatalf("%s: runtime = %q, want gateway", name, req.Runtime)
		}
		if d := e.Decide(context.Background(), req); !d.Allow {
			t.Fatalf("%s: denied by a gateway-only policy: %s", name, d.Reason)
		}
	}

	noRuntime := gatewayPolicyRequest("openrouter", "default", callAction, callerkind.Agent, "")
	noRuntime.Runtime = ""
	if d := e.Decide(context.Background(), noRuntime); d.Allow {
		t.Fatal("a request with no runtime must not be covered by an entry that lists runtimes")
	}
}
