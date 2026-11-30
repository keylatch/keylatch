package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/explain"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/registry"
)

func explainPolicyFile(t *testing.T, p policy.Policy) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, policy.Save(path, p))
	t.Setenv("KEYLATCH_POLICY_PATH", path)
}

func TestExplainPolicy_TextListsEveryCallerAndRuntime(t *testing.T) {
	cdIsolate(t)
	explainPolicyFile(t, policy.Policy{SchemaVersion: policy.SchemaVersion, Mode: policy.ModeEnforcing, DefaultDeny: true})

	res := cdExec(t, NewRootCommand(), nil, "policy", "explain")
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "policy: mode=enforcing default_deny=true rules=0")
	assert.Contains(t, res.out, "human-shell (")
	assert.Contains(t, res.out, "llm-session (")

	res = cdExec(t, NewRootCommand(), nil, "policy", "explain", "--actor", "llm-session")
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "llm-session (")
	assert.NotContains(t, res.out, "human-shell (")
}

func TestExplainPolicy_JSONForOneConnection(t *testing.T) {
	cdIsolate(t)
	explainPolicyFile(t, policy.Policy{SchemaVersion: policy.SchemaVersion, Mode: policy.ModeEnforcing, DefaultDeny: false})

	res := cdExec(t, NewRootCommand(), nil, "policy", "explain", "openai", "--json")
	require.NoError(t, res.e)
	var rep struct {
		Kind    string `json:"kind"`
		Callers []struct {
			Actor       string `json:"actor"`
			Connections []struct {
				Connection string `json:"connection"`
			} `json:"connections"`
		} `json:"callers"`
	}
	require.NoError(t, json.Unmarshal([]byte(res.out), &rep))
	assert.Equal(t, "policy", rep.Kind)
	require.NotEmpty(t, rep.Callers)
	for _, c := range rep.Callers {
		require.NotEmpty(t, c.Connections, c.Actor)
		assert.Equal(t, "openai", c.Connections[0].Connection)
	}
}

func TestExplainRun_JSONReportsTheDecision(t *testing.T) {
	cdIsolate(t)
	explainPolicyFile(t, policy.Policy{SchemaVersion: policy.SchemaVersion, Mode: policy.ModeEnforcing, DefaultDeny: false})

	res := cdExec(t, NewRootCommand(), nil, "policy", "explain", "openai", "--json", "--actor", "human-shell", "--cwd", t.TempDir(), "--", "ls", "-l")
	require.NoError(t, res.e)
	var rep map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.out), &rep))
	assert.Equal(t, "allow", rep["decision"])

	res = cdExec(t, NewRootCommand(), nil, "policy", "explain", "no-such-connection", "--", "ls")
	require.NoError(t, res.e, "an unknown connection is explained, not an error")
	assert.Contains(t, res.out, "decision:")
}

func TestExplain_RefusesBadArgumentsAndAnUnreadablePolicy(t *testing.T) {
	cdIsolate(t)
	explainPolicyFile(t, policy.Policy{SchemaVersion: policy.SchemaVersion, Mode: policy.ModeEnforcing})

	res := cdExec(t, NewRootCommand(), nil, "policy", "explain", "a", "b", "--", "ls")
	require.Error(t, res.e)
	assert.Contains(t, res.e.Error(), "usage: keylatch policy explain <connection> -- <command>")
	assert.Equal(t, exitcode.UserError, caExitCode(res.e))

	res = cdExec(t, NewRootCommand(), nil, "policy", "explain", "--", "ls")
	require.Error(t, res.e, "a command without a connection")

	broken := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(broken, []byte("{not json"), 0o600))
	t.Setenv("KEYLATCH_POLICY_PATH", broken)
	for _, args := range [][]string{{"policy", "explain"}, {"policy", "explain", "openai", "--", "ls"}} {
		res = cdExec(t, NewRootCommand(), nil, args...)
		require.Error(t, res.e, "%v", args)
		assert.Contains(t, res.e.Error(), "explain:", "%v", args)
	}
}

func TestExplainPolicy_MissingPolicyFileMeansDefaultDeny(t *testing.T) {
	cdIsolate(t)
	t.Setenv("KEYLATCH_POLICY_PATH", filepath.Join(t.TempDir(), "absent.json"))
	p, err := loadExplainPolicy(os.Getenv)
	require.NoError(t, err)
	assert.True(t, p.DefaultDeny)
	assert.Equal(t, policy.ModeEnforcing, p.Mode)
}

func TestExplainPolicy_FlagsRestrictedRulesAndListsDocumentConnections(t *testing.T) {
	cdIsolate(t)
	explainPolicyFile(t, policy.Policy{
		SchemaVersion: policy.SchemaVersion, Mode: policy.ModeEnforcing, DefaultDeny: true,
		Rules: []policy.Rule{{
			ID: "r-ls", Actor: "human-shell", Connections: []string{"openai"}, Capabilities: []string{"inject"},
			Commands: []string{"ls"}, CreatedAt: time.Now(),
		}},
	})
	doc, err := connpolicy.Parse([]byte(`{"schema_version": 2, "connection": "anthropic", "max_ttl": "10m",
  "callers": {"host": {"allow": true, "runtimes": ["gateway"]}}}`))
	require.NoError(t, err)
	require.NoError(t, (connpolicy.Store{Dir: paths.PolicyDir(os.Getenv)}).Replace(map[string]connpolicy.Document{"anthropic": doc}))

	res := cdExec(t, NewRootCommand(), nil, "policy", "explain", "--actor", "human-shell")
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "policy: mode=enforcing default_deny=true rules=1")
	assert.Contains(t, res.out, "[restricted by command or directory]", "the rule only covers ls")
	assert.Contains(t, res.out, "  anthropic\n", "a connection with a policy document is listed without a rule")
	assert.Contains(t, res.out, "  openai\n")
	assert.Contains(t, res.out, "note: rules limited by command or working directory")

	res = cdExec(t, NewRootCommand(), nil, "policy", "explain", "anthropic", "--actor", "human-shell", "--", "ls")
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "decision:")
}

func TestResolveConnection_ProviderWithoutBindingUsesTheTestEndpointHost(t *testing.T) {
	require.NoError(t, registry.Register(registry.ConnectionTemplate{
		Provider: "explain-nobinding", DisplayName: "Explain without a binding", Category: "test", AuthFlow: "api_key",
		AuthPlacement:  registry.AuthPlacement{In: "header", Name: "Authorization", Scheme: "Bearer"},
		StoragePathTpl: "default/test/explain-nobinding/default",
		TrustLevel:     registry.TrustLocalOnly,
		RuntimeSupport: registry.RuntimeSupport{Preferred: registry.RuntimeGateway, Supported: []registry.RuntimeMode{registry.RuntimeGateway}},
		SecretFields:   []registry.SecretField{{Name: "api_key", Required: true, Sensitive: true}},
		TestStrategy:   registry.TestStrategy{Kind: "http_get", Endpoint: "https://api.explain-nobinding.test/health", Expect: registry.TestExpectation{StatusCode: 200}},
	}))
	t.Cleanup(func() { _ = registry.InitFromConfig(context.Background(), func(string) string { return "" }) })

	for _, name := range []string{"explain-nobinding", "explain-nobinding:dev"} {
		c := resolveConnection(context.Background(), name)
		assert.True(t, c.Known, name)
		assert.Equal(t, "explain-nobinding", c.Provider, name)
		assert.Equal(t, []string{"api.explain-nobinding.test"}, c.Hosts, name)
		assert.Equal(t, []string{"gateway"}, c.Runtimes, name)
	}
}

func TestWriteRunText_RuleTTLAndApproval(t *testing.T) {
	rule, ttl, rt := "r-7", 600, "gateway"
	var out bytes.Buffer
	require.NoError(t, writeRunText(&out, explain.Report{
		Decision: "allow", Runtime: &rt, ChildLocation: "host", Containment: explain.Containment{Verdict: "none"},
		Approval: explain.ApprovalInfo{Required: true, Mode: "human"},
		Hosts:    []string{"api.a.test", "api.b.test"},
		Scope:    explain.Scope{RuleID: &rule, TTLSeconds: &ttl},
		Reasons:  []string{"permitted by policy rule r-7"},
		Rejected: []explain.Rejected{{Runtime: "raw", Why: "agents never get a raw value"}},
	}))
	for _, want := range []string{
		"decision:     allow", "runtime:      gateway", "child:        host (none)", "approval:     required (human)",
		"hosts:        api.a.test, api.b.test", "rule:         r-7", "ttl:          600s",
		"  - permitted by policy rule r-7", "other runtimes:", "  raw: agents never get a raw value",
	} {
		assert.Contains(t, out.String(), want)
	}
	assert.NotContains(t, out.String(), "fix:", "no fix line without a fix")
}

func TestExplainRun_RefusesASecondSeparator(t *testing.T) {
	cdIsolate(t)
	// The first -- is consumed by the parser; a second one leaves the command's own argument before it.
	res := cdExec(t, NewRootCommand(), nil, "policy", "explain", "openai", "--", "ls", "--", "x")
	require.Error(t, res.e)
	assert.Contains(t, res.e.Error(), "unexpected arguments before '--'")
	assert.Equal(t, exitcode.UserError, caExitCode(res.e))
}
