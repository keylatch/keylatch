package runner_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/redactor"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runner"
	"github.com/keylatch/keylatch/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockGatewayServer implements GatewayServerStarter for tests.
type mockGatewayServer struct {
	addr    string
	running bool
}

func (m *mockGatewayServer) Addr() string  { return m.addr }
func (m *mockGatewayServer) Running() bool { return m.running }

// sdkTmpl returns a minimal OpenAI ConnectionTemplate that declares SDK routes.
func sdkTmpl() registry.ConnectionTemplate {
	return registry.ConnectionTemplate{
		Provider:     "openai",
		SecretFields: []registry.SecretField{{Name: "api_key", EnvVar: "OPENAI_API_KEY"}},
		RuntimeSupport: registry.RuntimeSupport{
			Preferred: registry.RuntimeGateway,
			Supported: []registry.RuntimeMode{registry.RuntimeGateway},
			SDKRoutes: true,
		},
		InjectionRules: []registry.InjectionRule{
			{EnvVar: "OPENAI_API_KEY", Source: "api_key"},
		},
	}
}

// plainTmpl returns a template with typed gateway actions and no SDK routes.
func plainTmpl() registry.ConnectionTemplate {
	tmpl := sdkTmpl()
	tmpl.Provider = "stripe"
	tmpl.RuntimeSupport.SDKRoutes = false
	tmpl.InjectionRules = []registry.InjectionRule{{EnvVar: "STRIPE_API_KEY", Source: "api_key"}}
	return tmpl
}

// newGatewayDriverForTest returns a gateway driver with a temp store and random key.
func newGatewayDriverForTest(t *testing.T) runner.Driver {
	t.Helper()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "tokens.json")

	key := make([]byte, 32)
	rand.Read(key) //nolint:errcheck

	srv := &mockGatewayServer{addr: "127.0.0.1:17880", running: true}
	return runner.NewGatewayDriver(srv, key, storePath)
}

func runGatewayChild(t *testing.T, tmpl registry.ConnectionTemplate, command string) string {
	t.Helper()
	d := newGatewayDriverForTest(t)
	var outBuf strings.Builder
	_, err := d.Run(context.Background(), runner.ExecRequest{
		ConnectionSlug: tmpl.Provider,
		Capability:     "chat_completion",
		Command:        []string{"sh", "-c", command},
		Stdout:         &outBuf,
		Stderr:         &strings.Builder{},
	}, tmpl)
	require.NoError(t, err)
	return outBuf.String()
}

// TestGatewayDriver_BaseURLInjected verifies that OPENAI_BASE_URL is set to the
// provider's mount point on the gateway for a template with SDK routes.
func TestGatewayDriver_BaseURLInjected(t *testing.T) {
	out := runGatewayChild(t, sdkTmpl(), fmt.Sprintf("printenv %s", "OPENAI_BASE_URL"))
	assert.Contains(t, out, "http://127.0.0.1:17880/sdk/openai/v1",
		"OPENAI_BASE_URL must point to the gateway address")
}

// TestGatewayDriver_GatewayURLAlwaysInjected verifies that the child gets
// KEYLATCH_GATEWAY_URL whether or not the template declares SDK routes.
func TestGatewayDriver_GatewayURLAlwaysInjected(t *testing.T) {
	for name, tmpl := range map[string]registry.ConnectionTemplate{"sdk routes": sdkTmpl(), "typed actions only": plainTmpl()} {
		t.Run(name, func(t *testing.T) {
			out := runGatewayChild(t, tmpl, "printenv KEYLATCH_GATEWAY_URL")
			assert.Equal(t, "http://127.0.0.1:17880", strings.TrimSpace(out))
		})
	}
}

// TestGatewayDriver_NoSDKVariablesWithoutSDKRoutes verifies that a template
// without SDK routes gets neither a base URL nor a key variable.
func TestGatewayDriver_NoSDKVariablesWithoutSDKRoutes(t *testing.T) {
	out := runGatewayChild(t, plainTmpl(), "printenv")
	env := mxEnvOf(out)
	assert.NotContains(t, env, "STRIPE_BASE_URL")
	assert.NotContains(t, env, "STRIPE_API_KEY", "the provider key variable is stripped, not set to the token")
	assert.NotEmpty(t, env["KEYLATCH_GATEWAY_TOKEN"])
	assert.Equal(t, "gateway", env["KEYLATCH_RUNTIME"])
}

// TestGatewayDriver_SessionTokenPresent verifies KEYLATCH_GATEWAY_TOKEN is set.
func TestGatewayDriver_SessionTokenPresent(t *testing.T) {
	out := runGatewayChild(t, sdkTmpl(), "printenv KEYLATCH_GATEWAY_TOKEN | tr a-z A-Z")

	// JWT has three dot-separated segments.
	parts := strings.Split(strings.TrimSpace(out), ".")
	assert.Len(t, parts, 3,
		"KEYLATCH_GATEWAY_TOKEN must be a JWT (header.payload.sig)")
}

// TestGatewayDriver_ManagerAuthAbsent verifies the child never inherits the
// password manager's own session, in the default or the clean environment.
func TestGatewayDriver_ManagerAuthAbsent(t *testing.T) {
	t.Setenv("BW_SESSION", "synthetic-manager-session")
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "synthetic-service-account")
	t.Setenv("OP_SESSION_synthetic", "synthetic-cli-session")

	for _, clean := range []bool{false, true} {
		d := newGatewayDriverForTest(t)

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

// TestGatewayDriver_ProviderAPIKeyAbsent verifies the provider API key is
// NOT present in the child environment (same security invariant as direct injection).
func TestGatewayDriver_ProviderAPIKeyAbsent(t *testing.T) {
	const fakeKey = "sk-FAKE-OPENAI-KEY-MUST-NOT-LEAK"
	t.Setenv("OPENAI_API_KEY", fakeKey)

	output := runGatewayChild(t, sdkTmpl(), "printenv")
	// The SDK needs a key to start, so the key variable is set, but to the
	// session token and never to the provider key.
	assert.NotContains(t, output, fakeKey,
		"provider API key value must not appear in child environment")
	env := mxEnvOf(output)
	assert.NotEmpty(t, env["KEYLATCH_GATEWAY_TOKEN"])
	assert.Equal(t, env["KEYLATCH_GATEWAY_TOKEN"], env["OPENAI_API_KEY"],
		"the SDK key variable carries the session token")
}

// TestGatewayDriver_RuntimeEnvVar verifies KEYLATCH_RUNTIME is set to gateway.
func TestGatewayDriver_RuntimeEnvVar(t *testing.T) {
	out := runGatewayChild(t, sdkTmpl(), "printenv KEYLATCH_RUNTIME")
	assert.Equal(t, "gateway", strings.TrimSpace(out), "KEYLATCH_RUNTIME must be set to gateway")
}

// TestGatewayDriver_ReceiptFields verifies the receipt has correct fields.
func TestGatewayDriver_ReceiptFields(t *testing.T) {
	d := newGatewayDriverForTest(t)

	req := runner.ExecRequest{
		ConnectionSlug: "openai",
		Capability:     "chat_completion",
		Command:        []string{"sh", "-c", "true"},
		Stderr:         &strings.Builder{},
	}

	receipt, err := d.Run(context.Background(), req, sdkTmpl())
	require.NoError(t, err)

	assert.Equal(t, "gateway", receipt.Runtime)
	assert.Equal(t, "allowed", receipt.PolicyDecision)
	assert.Equal(t, "openai", receipt.Provider)
}

// TestGatewayDriver_SessionTokenInKeyVarsIsRedactedFromOutput verifies the
// child output guard redacts the session token from every SDK key variable, so
// a tool that echoes OPENAI_API_KEY or ANTHROPIC_API_KEY does not print it.
func TestGatewayDriver_SessionTokenInKeyVarsIsRedactedFromOutput(t *testing.T) {
	d := newGatewayDriverForTest(t)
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

// childTokenMaxUses mirrors the cap applied to gateway child tokens.
const childTokenMaxUses = 10000

// runChildToken runs command through the gateway driver and returns the single minted token.
func runChildToken(t *testing.T, command []string) (token.Token, error) {
	t.Helper()
	store := filepath.Join(t.TempDir(), "tokens.json")
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)

	d := runner.NewGatewayDriver(&mockGatewayServer{addr: "127.0.0.1:17880", running: true}, key, store)
	_, runErr := d.Run(context.Background(), runner.ExecRequest{
		ConnectionSlug: "openai",
		Capability:     "chat_completion",
		Command:        command,
		Stdout:         &strings.Builder{},
		Stderr:         &strings.Builder{},
	}, sdkTmpl())

	records, err := token.List(token.ListOpts{IncludeRevoked: true}, store)
	require.NoError(t, err)
	require.Len(t, records, 1)
	return records[0], runErr
}

func TestGatewayChildToken_HumanChildIsBoundedAndRevoked(t *testing.T) {
	testutil.ClearLLMSessionEnv(t)
	tok, err := runChildToken(t, []string{"sh", "-c", "exit 0"})
	require.NoError(t, err)
	assert.False(t, tok.LLMSession)
	assert.Equal(t, childTokenMaxUses, tok.MaxUses)
	assert.True(t, tok.Revoked)
}

func TestGatewayChildToken_AgentSessionIsMarked(t *testing.T) {
	testutil.ClearLLMSessionEnv(t)
	t.Setenv("CREDENTIALS_LLM_SESSION", "1")
	tok, err := runChildToken(t, []string{"sh", "-c", "exit 0"})
	require.NoError(t, err)
	assert.True(t, tok.LLMSession)
}

func TestGatewayChildToken_RevokedAfterNonZeroExit(t *testing.T) {
	testutil.ClearLLMSessionEnv(t)
	tok, err := runChildToken(t, []string{"sh", "-c", "exit 3"})
	require.NoError(t, err)
	assert.True(t, tok.Revoked)
}

func TestGatewayChildToken_RevokedWhenExecFails(t *testing.T) {
	testutil.ClearLLMSessionEnv(t)
	tok, err := runChildToken(t, []string{"/nonexistent/bin"})
	require.Error(t, err)
	assert.True(t, tok.Revoked)
}

func TestGatewayChildToken_HarnessExecutableIsMarked(t *testing.T) {
	testutil.ClearLLMSessionEnv(t)
	tok, err := runChildToken(t, harnessNamedCommand(t))
	require.NoError(t, err)
	assert.True(t, tok.LLMSession)
}

// harnessNamedCommand returns a command whose executable is named "claude" and
// exits 0. Windows cannot run a shebang script, so it uses a renamed cmd.exe.
func harnessNamedCommand(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	if goruntime.GOOS != "windows" {
		script := filepath.Join(dir, "claude")
		require.NoError(t, os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755))
		return []string{script}
	}
	src, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"))
	require.NoError(t, err)
	exe := filepath.Join(dir, "claude.exe")
	require.NoError(t, os.WriteFile(exe, src, 0o755))
	return []string{exe, "/c", "exit 0"}
}
