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

	// The functions the call sites use ask with the gateway runtime too.
	var seen []enforce.Request
	capture := func(_ context.Context, r enforce.Request) enforce.Decision {
		seen = append(seen, r)
		return enforce.Decision{Allow: true}
	}
	callPolicyVerdict(context.Background(), capture, "openrouter", "default", callerkind.Agent, "")
	if err := mcpProxyAuthorize(capture, "openrouter", "default", callerkind.Agent)(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0].Runtime != "gateway" || seen[1].Runtime != "gateway" || seen[0].Action != callAction {
		t.Fatalf("call sites asked %+v", seen)
	}
	deny := func(context.Context, enforce.Request) enforce.Decision { return enforce.Decision{Reason: "no"} }
	if mcpProxyAuthorize(deny, "openrouter", "default", callerkind.Agent)(context.Background()) == nil {
		t.Fatal("a denial must stop the MCP proxy")
	}

	noRuntime := gatewayPolicyRequest("openrouter", "default", callAction, callerkind.Agent, "")
	noRuntime.Runtime = ""
	if d := e.Decide(context.Background(), noRuntime); d.Allow {
		t.Fatal("a request with no runtime must not be covered by an entry that lists runtimes")
	}
}
