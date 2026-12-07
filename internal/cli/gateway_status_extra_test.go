package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/paths"
)

func runGatewayStatusCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	res := cdExec(t, NewRootCommand(), nil, append([]string{"gateway", "status"}, args...)...)
	return res.out, res.e
}

func saveProxyOperatorConfig(t *testing.T, home string) {
	t.Helper()
	cfg := proxyTestConfig([]string{"octo/a"}, nil)
	cfg.Version = 1
	cfg.Gateway = &config.GatewayConfig{Service: &config.GatewayServiceConfig{Listen: "10.0.2.2:7878", AllowSource: []string{"10.0.2.0/24"}}}
	require.NoError(t, config.Save(paths.DefaultConfig(home), cfg))
}

func TestGatewayStatus_PrintsTheProxyCAFingerprintOnlyWhenAProxyIsConfigured(t *testing.T) {
	home, _ := systemdTestEnv(t)
	out, err := runGatewayStatusCLI(t)
	require.NoError(t, err)
	assert.Contains(t, out, "gateway: stopped (pid: n/a)")
	assert.NotContains(t, out, "proxy CA")

	saveProxyOperatorConfig(t, home)
	ca, err := loadProxyCA(func(k string) string { return os.Getenv(k) }, []string{"github.com"})
	require.NoError(t, err)
	block, _ := pem.Decode(ca.CertPEM())
	require.NotNil(t, block)
	sum := sha256.Sum256(block.Bytes)

	out, err = runGatewayStatusCLI(t)
	require.NoError(t, err)
	assert.Contains(t, out, "proxy CA sha256: "+hex.EncodeToString(sum[:]))
	assert.NotContains(t, out, "PRIVATE KEY")
}

func TestGatewayStatusJSON_CarriesTheApplyConfigAndTheProxyCA(t *testing.T) {
	home, _ := systemdTestEnv(t)
	saveProxyOperatorConfig(t, home)
	ca, err := loadProxyCA(func(k string) string { return os.Getenv(k) }, []string{"github.com"})
	require.NoError(t, err)

	out, err := runGatewayStatusCLI(t, "--json")
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &doc))
	assert.Equal(t, "10.0.2.2:7878", doc["listen"])
	assert.Equal(t, string(ca.CertPEM()), doc["proxy_ca_pem"])
	assert.NotEmpty(t, doc["proxy_ca_sha256"])
	cfg, ok := doc["config"].(map[string]any)
	require.True(t, ok, "config section: %v", doc["config"])
	assert.NotEmpty(t, cfg)
	assert.NotContains(t, out, "PRIVATE KEY")
}

func TestGatewayStatusJSON_WithoutProxyHasNoCA(t *testing.T) {
	systemdTestEnv(t)
	out, err := runGatewayStatusCLI(t, "--json")
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &doc))
	assert.NotContains(t, doc, "proxy_ca_pem")
	assert.NotContains(t, doc, "proxy_ca_sha256")
	assert.Contains(t, doc, "config")
}

func TestGatewayStatus_UnreadableOperatorConfig(t *testing.T) {
	home, _ := systemdTestEnv(t)
	path := paths.DefaultConfig(home)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))

	_, err := runGatewayStatusCLI(t, "--json")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "operator config cannot be read")

	out, err := runGatewayStatusCLI(t)
	require.NoError(t, err, "the text form does not need the operator config")
	assert.NotContains(t, out, "proxy CA")
}

func TestGatewayStatus_ProxyCAThatCannotBeCreatedIsLeftOut(t *testing.T) {
	home, _ := systemdTestEnv(t)
	saveProxyOperatorConfig(t, home)
	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	t.Setenv("KEYLATCH_GATEWAY_DIR", filepath.Join(blocker, "gw"))

	out, err := runGatewayStatusCLI(t)
	require.NoError(t, err, "status still answers")
	assert.Contains(t, out, "gateway: stopped")
	assert.NotContains(t, out, "proxy CA")

	out, err = runGatewayStatusCLI(t, "--json")
	require.NoError(t, err)
	assert.NotContains(t, out, "proxy_ca_pem")
}
