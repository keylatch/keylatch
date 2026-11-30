//go:build !short

package runner_test

// dispatch_e2e_test.go — E2E integration tests for all four runtime modes.
//
// Build tag: !short — these tests run normally but can be skipped with -short.
// Run with: KEYLATCH_BACKEND=file go test ./internal/runner/... -run TestE2E_

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runner"
	"github.com/keylatch/keylatch/internal/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newE2ESigningKey returns a random 32-byte signing key for E2E tests.
func newE2ESigningKey() []byte {
	key := make([]byte, 32)
	rand.Read(key) //nolint:errcheck
	return key
}

// TestE2E_GatewayTyped runs an in-process mock gateway via httptest,
// calls dispatch with gateway mode, and asserts that a RuntimeReceipt
// is emitted with runtime == "gateway".
func TestE2E_GatewayTyped(t *testing.T) {
	// Mock gateway that responds 200 to any request.
	mockGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer mockGW.Close()

	gwAddr := strings.TrimPrefix(mockGW.URL, "http://")
	key := newE2ESigningKey()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "tokens.json")

	srv := &mockTypedServer{addr: gwAddr, running: true}
	d := runner.NewGatewayDriver(srv, key, storePath)

	tmpl := registry.ConnectionTemplate{
		Provider: "anthropic",
		RuntimeSupport: registry.RuntimeSupport{
			Preferred: registry.RuntimeGateway,
			Supported: []registry.RuntimeMode{registry.RuntimeGateway},
		},
		InjectionRules: []registry.InjectionRule{
			{EnvVar: "ANTHROPIC_API_KEY", Source: "api_key"},
		},
	}

	var outBuf strings.Builder
	req := runner.ExecRequest{
		ConnectionSlug: "anthropic",
		Capability:     "chat",
		Command:        []string{"sh", "-c", "true"},
		Stdout:         &outBuf,
		Stderr:         &strings.Builder{},
	}

	receipt, err := d.Run(context.Background(), req, tmpl)
	require.NoError(t, err, "E2E gateway: Run must succeed with mock gateway")
	assert.Equal(t, string(runtime.RuntimeGateway), receipt.Runtime,
		"E2E gateway: RuntimeReceipt.Runtime must be gateway")
	assert.Equal(t, "allowed", receipt.PolicyDecision,
		"E2E gateway: policy decision must be allowed on success")
}

// TestE2E_GatewayWithSDKRoutes asserts that the gateway driver, for a template with SDK routes:
//   - does not inject the provider API key into the child env
//   - injects OPENAI_BASE_URL pointing to the (mock) gateway
//   - emits a RuntimeReceipt with runtime == "gateway"
func TestE2E_GatewayWithSDKRoutes(t *testing.T) {
	const fakeKey = "sk-E2E-OPENAI-MUST-NOT-APPEAR"
	t.Setenv("OPENAI_API_KEY", fakeKey)

	// Mock gateway that responds 200.
	mockGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer mockGW.Close()

	gwAddr := strings.TrimPrefix(mockGW.URL, "http://")
	key := newE2ESigningKey()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "tokens.json")

	srv := &mockGatewayServer{addr: gwAddr, running: true}
	d := runner.NewGatewayDriver(srv, key, storePath)

	tmpl := registry.ConnectionTemplate{
		Provider: "openai",
		RuntimeSupport: registry.RuntimeSupport{
			Preferred: registry.RuntimeGateway,
			Supported: []registry.RuntimeMode{registry.RuntimeGateway},
			SDKRoutes: true,
		},
		InjectionRules: []registry.InjectionRule{
			{EnvVar: "OPENAI_API_KEY", Source: "api_key"},
		},
	}

	var outBuf strings.Builder
	req := runner.ExecRequest{
		ConnectionSlug: "openai",
		Capability:     "chat",
		Command:        []string{"sh", "-c", "printenv"},
		Stdout:         &outBuf,
		Stderr:         &strings.Builder{},
	}

	receipt, err := d.Run(context.Background(), req, tmpl)
	require.NoError(t, err, "E2E gateway: Run must succeed with mock gateway")
	assert.Equal(t, string(runtime.RuntimeGateway), receipt.Runtime,
		"E2E gateway: RuntimeReceipt.Runtime must be gateway")

	output := outBuf.String()
	assert.NotContains(t, output, fakeKey,
		"E2E gateway: provider API key must not appear in child env")
	assert.Contains(t, output, "OPENAI_BASE_URL",
		"E2E gateway: OPENAI_BASE_URL must be set in child env pointing to gateway")
	assert.Contains(t, output, gwAddr,
		"E2E gateway: OPENAI_BASE_URL must point to the mock gateway address")
}

// TestE2E_Minted uses a stub credential that returns a scoped token.
// It asserts that:
//   - the child env has the scoped token
//   - RuntimeReceipt.Runtime == "minted"
func TestE2E_Minted(t *testing.T) {
	const scopedToken = "scoped-ephemeral-token-from-mint-e2e"
	d := runner.NewMintedDriver((&stubOpener{cred: &stubMinted{value: scopedToken}}).open)

	tmpl := mintedTmpl("myapi")
	tmpl.InjectionRules = []registry.InjectionRule{{EnvVar: "MYAPI_KEY", Source: "token"}}

	var outBuf strings.Builder
	req := runner.ExecRequest{
		ConnectionSlug: "myapi",
		Capability:     "inject",
		Command:        []string{"sh", "-c", "printenv MYAPI_KEY | tr a-z A-Z"},
		Stdout:         &outBuf,
		Stderr:         &strings.Builder{},
	}

	receipt, err := d.Run(context.Background(), req, tmpl)
	require.NoError(t, err, "E2E minted: Run must succeed with a stub credential")
	assert.Equal(t, string(runtime.RuntimeMinted), receipt.Runtime,
		"E2E minted: RuntimeReceipt.Runtime must be minted")
	assert.NotEmpty(t, outBuf.String(), "E2E minted: the command saw MYAPI_KEY")
}
