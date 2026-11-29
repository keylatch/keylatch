package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/broker"
	"github.com/keylatch/keylatch/internal/testutil"
)

// newTestBrokerForDryRun creates an isolated BrokerImpl for dry-run CLI tests.
func newTestBrokerForDryRun(t *testing.T) *broker.BrokerImpl {
	t.Helper()
	return broker.NewBroker(context.Background(), map[string]broker.ExchangeStrategy{
		"openrouter": &testBrokerStrategy{provider: "openrouter"},
	}, &testutil.AuditRecorder{}, []byte("dryrun-test-hmac-key-32-bytes-!!"))
}

// TestBrokerDryRun_OutOfProcess verifies dry-run CLI returns no credential leakage
// regardless of in/out-of-process state.
func TestBrokerDryRun_OutOfProcess(t *testing.T) {
	t.Parallel()
	var errBuf bytes.Buffer
	cmd := newBrokerDryRunCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&errBuf)
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"openrouter", "node script.js"})
	_ = cmd.Execute()
	noTokenLeakage(t, errBuf.String())
}

// TestBrokerDryRun_ReportsPolicyDecision verifies that every dry-run report
// carries PolicyNotEvaluated and a reason, even for a command a policy might
// refuse: the dry run does not consult the policy engine, so it never reports
// "allow".
func TestBrokerDryRun_ReportsPolicyDecision(t *testing.T) {
	t.Parallel()
	b := newTestBrokerForDryRun(t)
	handle := broker.NewBrokerHandle(b)

	result, err := handle.DryRunExchange("openrouter", "curl https://evil.example.com")
	if err != nil {
		t.Fatalf("DryRunExchange: %v", err)
	}
	if result.PolicyDecision != broker.PolicyNotEvaluated {
		t.Errorf("PolicyDecision = %q, want %q", result.PolicyDecision, broker.PolicyNotEvaluated)
	}
	if result.Reason != "policy not evaluated" {
		t.Errorf("Reason = %q, want %q", result.Reason, "policy not evaluated")
	}
	if len(result.ScopesRequested) == 0 {
		t.Error("ScopesRequested must not be empty")
	}
	if result.ScopedTokenTTL <= 0 {
		t.Error("ScopedTokenTTL must be positive")
	}
}

// TestBrokerDryRun_UnsupportedProvider verifies that dry-run returns an actionable
// error for a provider with no broker configuration.
func TestBrokerDryRun_UnsupportedProvider(t *testing.T) {
	t.Parallel()
	b := newTestBrokerForDryRun(t)
	handle := broker.NewBrokerHandle(b)

	_, err := handle.DryRunExchange("no-such-provider", "node")
	if err == nil {
		t.Fatal("expected error for unsupported provider, got nil")
	}
	if !strings.Contains(err.Error(), "no broker configuration") &&
		err != broker.ErrProviderNoBrokerConfig {
		t.Errorf("expected ErrProviderNoBrokerConfig, got %v", err)
	}
}

// TestBrokerDryRun_NoCacheMutation verifies that DryRunExchange never mutates
// the broker cache.
func TestBrokerDryRun_NoCacheMutation(t *testing.T) {
	t.Parallel()
	b := newTestBrokerForDryRun(t)
	handle := broker.NewBrokerHandle(b)

	before, err := handle.ListGrants()
	if err != nil {
		t.Fatalf("ListGrants before: %v", err)
	}

	_, err = handle.DryRunExchange("openrouter", "node")
	if err != nil {
		t.Fatalf("DryRunExchange: %v", err)
	}

	after, err := handle.ListGrants()
	if err != nil {
		t.Fatalf("ListGrants after: %v", err)
	}

	if len(after) != len(before) {
		t.Errorf("DryRunExchange mutated cache: before=%d after=%d grants", len(before), len(after))
	}
}

// TestBrokerDryRun_JSON verifies that the dry-run CLI command emits valid JSON
// with the --json flag.
func TestBrokerDryRun_JSON(t *testing.T) {
	// Not parallel: modifies brokerHandleFactory singleton.
	b := newTestBrokerForDryRun(t)
	withBrokerHandle(t, b)

	var out bytes.Buffer
	cmd := newBrokerDryRunCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"--json", "openrouter", "node"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("dry-run --json: %v", err)
	}

	raw := out.String()
	noTokenLeakage(t, raw)

	var payload brokerDryRunOutput
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Errorf("dry-run --json output is not valid JSON: %v (output: %q)", err, raw)
	}
	if payload.Provider != "openrouter" {
		t.Errorf("provider = %q, want openrouter", payload.Provider)
	}
	if strings.Contains(raw, "sk-") {
		t.Error("dry-run JSON must not contain sk- prefix tokens")
	}
}

func TestTokenCmd_HasNoBrokerSubcommand(t *testing.T) {
	t.Parallel()
	cmd := newTokenCmd()
	if cmd.HasSubCommands() {
		t.Fatal("token must have no subcommands; the hidden `token broker` stubs were removed")
	}
	if !cmd.Hidden {
		t.Fatal("empty token group must stay hidden")
	}
}
