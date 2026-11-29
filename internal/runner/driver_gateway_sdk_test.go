package runner_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/redactor"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockGatewayServer implements GatewaySDKServerStarter for tests.
type mockGatewayServer struct {
	addr    string
	running bool
}

func (m *mockGatewayServer) Addr() string  { return m.addr }
func (m *mockGatewayServer) Running() bool { return m.running }

// sdkTmpl returns a minimal OpenAI ConnectionTemplate for gateway_sdk tests.
func sdkTmpl() registry.ConnectionTemplate {
	return registry.ConnectionTemplate{
		Provider: "openai",
		RuntimeSupport: registry.RuntimeSupport{
			Preferred: registry.RuntimeGatewaySDK,
			Supported: []registry.RuntimeMode{registry.RuntimeGatewaySDK},
		},
		InjectionRules: []registry.InjectionRule{
			{EnvVar: "OPENAI_API_KEY", Source: "api_key"},
		},
	}
}

// newSDKDriverForTest returns a gatewaySdkDriver with a temp store and random key.
func newSDKDriverForTest(t *testing.T) runner.Driver {
	t.Helper()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "tokens.json")

	key := make([]byte, 32)
	rand.Read(key) //nolint:errcheck

	srv := &mockGatewayServer{addr: "127.0.0.1:17880", running: true}
	return runner.NewGatewaySDKDriver(srv, key, storePath)
}

// TestGatewaySDKDriver_BaseURLInjected verifies that OPENAI_BASE_URL is set
// to the gateway address in the child environment.
func TestGatewaySDKDriver_BaseURLInjected(t *testing.T) {
	d := newSDKDriverForTest(t)

	var outBuf strings.Builder
	req := runner.ExecRequest{
		ConnectionSlug: "openai",
		Capability:     "chat_completion",
		Command:        []string{"sh", "-c", fmt.Sprintf("printenv %s", "OPENAI_BASE_URL")},
		Stdout:         &outBuf,
		Stderr:         &strings.Builder{},
	}

	_, err := d.Run(context.Background(), req, sdkTmpl())
	require.NoError(t, err)

	assert.Contains(t, outBuf.String(), "127.0.0.1:17880",
		"OPENAI_BASE_URL must point to the gateway address")
}

// TestGatewaySDKDriver_SessionTokenPresent verifies KEYLATCH_GATEWAY_TOKEN is set.
func TestGatewaySDKDriver_SessionTokenPresent(t *testing.T) {
	d := newSDKDriverForTest(t)

	var outBuf strings.Builder
	req := runner.ExecRequest{
		ConnectionSlug: "openai",
		Capability:     "chat_completion",
		Command:        []string{"sh", "-c", "printenv KEYLATCH_GATEWAY_TOKEN | tr a-z A-Z"},
		Stdout:         &outBuf,
		Stderr:         &strings.Builder{},
	}

	_, err := d.Run(context.Background(), req, sdkTmpl())
	require.NoError(t, err)

	// JWT has three dot-separated segments.
	output := strings.TrimSpace(outBuf.String())
	parts := strings.Split(output, ".")
	assert.Len(t, parts, 3,
		"KEYLATCH_GATEWAY_TOKEN must be a JWT (header.payload.sig)")
}

// TestGatewaySDKDriver_ManagerAuthAbsent verifies the child never inherits the
// password manager's own session, in the default or the clean environment.
func TestGatewaySDKDriver_ManagerAuthAbsent(t *testing.T) {
	t.Setenv("BW_SESSION", "synthetic-manager-session")
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "synthetic-service-account")
	t.Setenv("OP_SESSION_synthetic", "synthetic-cli-session")

	for _, clean := range []bool{false, true} {
		d := newSDKDriverForTest(t)

		var outBuf strings.Builder
		req := runner.ExecRequest{
			ConnectionSlug: "openai",
			Capability:     "chat_completion",
			Command:        []string{"sh", "-c", "printenv"},
			Stdout:         &outBuf,
			Stderr:         &strings.Builder{},
			CleanEnv:       clean,
			ExtraEnvVars:   []string{"BW_SESSION", "OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_synthetic"},
		}

		_, err := d.Run(context.Background(), req, sdkTmpl())
		require.NoError(t, err)

		for _, name := range req.ExtraEnvVars {
			assert.NotContains(t, outBuf.String(), name+"=",
				"manager authentication must not reach the child (clean env: %v)", clean)
		}
	}
}

// TestGatewaySDKDriver_ProviderAPIKeyAbsent verifies the provider API key is
// NOT present in the child environment (same security invariant as direct injection).
func TestGatewaySDKDriver_ProviderAPIKeyAbsent(t *testing.T) {
	const fakeKey = "sk-FAKE-OPENAI-KEY-MUST-NOT-LEAK"
	t.Setenv("OPENAI_API_KEY", fakeKey)

	d := newSDKDriverForTest(t)

	var outBuf strings.Builder
	req := runner.ExecRequest{
		ConnectionSlug: "openai",
		Capability:     "chat_completion",
		Command:        []string{"sh", "-c", "printenv"},
		Stdout:         &outBuf,
		Stderr:         &strings.Builder{},
	}

	_, err := d.Run(context.Background(), req, sdkTmpl())
	require.NoError(t, err)

	output := outBuf.String()
	// The SDK needs a key to start, so the key variable is set, but to the
	// session token and never to the provider key.
	assert.NotContains(t, output, fakeKey,
		"provider API key value must not appear in child environment")
	env := mxEnvOf(output)
	assert.NotEmpty(t, env["KEYLATCH_GATEWAY_TOKEN"])
	assert.Equal(t, env["KEYLATCH_GATEWAY_TOKEN"], env["OPENAI_API_KEY"],
		"the SDK key variable carries the session token")
}

// TestGatewaySDKDriver_RuntimeEnvVar verifies KEYLATCH_RUNTIME is set to gateway_sdk.
func TestGatewaySDKDriver_RuntimeEnvVar(t *testing.T) {
	d := newSDKDriverForTest(t)

	var outBuf strings.Builder
	req := runner.ExecRequest{
		ConnectionSlug: "openai",
		Capability:     "chat_completion",
		Command:        []string{"sh", "-c", "printenv KEYLATCH_RUNTIME"},
		Stdout:         &outBuf,
		Stderr:         &strings.Builder{},
	}

	_, err := d.Run(context.Background(), req, sdkTmpl())
	require.NoError(t, err)

	assert.Contains(t, outBuf.String(), "gateway_sdk",
		"KEYLATCH_RUNTIME must be set to gateway_sdk")
}

// TestGatewaySDKDriver_ReceiptFields verifies the receipt has correct fields.
func TestGatewaySDKDriver_ReceiptFields(t *testing.T) {
	d := newSDKDriverForTest(t)

	req := runner.ExecRequest{
		ConnectionSlug: "openai",
		Capability:     "chat_completion",
		Command:        []string{"sh", "-c", "true"},
		Stderr:         &strings.Builder{},
	}

	receipt, err := d.Run(context.Background(), req, sdkTmpl())
	require.NoError(t, err)

	assert.Equal(t, "gateway_sdk", receipt.Runtime)
	assert.Equal(t, "allowed", receipt.PolicyDecision)
	assert.Equal(t, "openai", receipt.Provider)
}

// TestGatewaySDKDriver_SessionTokenInKeyVarsIsRedactedFromOutput verifies the
// child output guard redacts the session token from every SDK key variable, so
// a tool that echoes OPENAI_API_KEY or ANTHROPIC_API_KEY does not print it.
func TestGatewaySDKDriver_SessionTokenInKeyVarsIsRedactedFromOutput(t *testing.T) {
	d := newSDKDriverForTest(t)
	tmpl := sdkTmpl()
	tmpl.InjectionRules = []registry.InjectionRule{
		{EnvVar: "OPENAI_API_KEY", Source: "api_key"},
		{EnvVar: "ANTHROPIC_API_KEY", Source: "api_key"},
		{EnvVar: "OPENROUTER_API_KEY", Source: "api_key"},
	}

	var outBuf, errBuf strings.Builder
	req := runner.ExecRequest{
		ConnectionSlug: "openai",
		Capability:     "chat_completion",
		Command: []string{"sh", "-c",
			"echo OPENAI=$OPENAI_API_KEY ANTHROPIC=$ANTHROPIC_API_KEY OPENROUTER=$OPENROUTER_API_KEY TOKEN=$KEYLATCH_GATEWAY_TOKEN; " +
				"echo $OPENAI_API_KEY >&2"},
		Stdout: &outBuf,
		Stderr: &errBuf,
	}
	_, err := d.Run(context.Background(), req, tmpl)
	require.NoError(t, err)

	for _, out := range []string{outBuf.String(), errBuf.String()} {
		assert.NotContains(t, out, "eyJ", "a session token must not reach the output")
		assert.Contains(t, out, redactor.Marker)
	}
	assert.Equal(t, 4, strings.Count(outBuf.String(), redactor.Marker), "every key variable and the gateway token are redacted")
}
