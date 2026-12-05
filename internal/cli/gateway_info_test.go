package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadOperatorCfg(t *testing.T, home string) config.Config {
	t.Helper()
	cfg, err := config.Load(paths.DefaultConfig(home))
	require.NoError(t, err)
	return cfg
}

func TestGatewayInfo_ValueFreeAndFingerprintsTheCA(t *testing.T) {
	home, _ := systemdTestEnv(t)
	cfg := proxyTestConfig([]string{"octo/a"}, nil)
	cfg.Version = 1
	cfg.Gateway = &config.GatewayConfig{Service: &config.GatewayServiceConfig{Listen: "10.0.2.2:7878", AllowSource: []string{"10.0.2.0/24"}, GitHubMint: "github-app"}}
	require.NoError(t, config.Save(paths.DefaultConfig(home), cfg))

	// A CA, a caller token, a sealed credential and a vault ref exist on disk; none may leak.
	lookup := func(k string) string { return os.Getenv(k) }
	ca, err := loadProxyCA(lookup, []string{"github.com"})
	require.NoError(t, err)
	token, err := ensureProxyCallerToken(proxyCallerTokenPath(lookup))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(home, "gw", "op-sa.cred"), []byte("sealed-credential-bytes"), 0o600))
	keyPEM, _ := os.ReadFile(proxyCAKeyPath(lookup))

	loaded := loadOperatorCfg(t, home)
	info := buildGatewayInfo(loaded, settingsFromConfig(loaded), os.Getenv)
	out := string(info.json())
	assert.Equal(t, "10.0.2.2:7878", info.Listen)
	assert.Equal(t, []string{"10.0.2.0/24"}, info.AllowSource)
	assert.Equal(t, "github-app", info.GitHubMint)
	require.Len(t, info.Proxies, 1)
	assert.Equal(t, "octo", info.Proxies[0].Installations[0].Owner)
	assert.Equal(t, 1, info.Schema)
	require.NotNil(t, info.GitHubMintPolicy)
	assert.Equal(t, map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read", "issues": "write", "actions": "read", "checks": "read"}, info.GitHubMintPolicy.PermissionCeiling)
	assert.Equal(t, []string{"service", "host"}, info.GitHubMintPolicy.Callers)
	assert.Equal(t, 3600, info.GitHubMintPolicy.MaxTTL)

	require.NotNil(t, info.CA)
	block, _ := pem.Decode([]byte(info.CA.PEM))
	require.NotNil(t, block)
	sum := sha256.Sum256(block.Bytes)
	assert.Equal(t, hex.EncodeToString(sum[:]), info.CA.SHA256)
	assert.Equal(t, string(ca.CertPEM()), info.CA.PEM)

	keyBody := strings.Split(string(keyPEM), "\n")[1]
	for _, secret := range []string{token, "PRIVATE", keyBody, "proxy-ca.key", "proxy-token", "kek.cred", "op-sa", "sealed-credential", "op://", home, "ghs_", "x-access-token"} {
		assert.NotContains(t, out, secret, "info must not contain %q", secret)
	}
}

func TestGatewayInfo_OmitsInvalidListenersAndMissingCA(t *testing.T) {
	home, _ := systemdTestEnv(t)
	cfg := proxyTestConfig([]string{"other/a"}, nil) // belongs to another owner than the installation
	cfg.Version = 1
	require.NoError(t, config.Save(paths.DefaultConfig(home), cfg))
	loaded := loadOperatorCfg(t, home)
	info := buildGatewayInfo(loaded, settingsFromConfig(loaded), os.Getenv)
	assert.Empty(t, info.Proxies)
	assert.Nil(t, info.CA)
}

func TestGatewayStatusJSON(t *testing.T) {
	home, _ := systemdTestEnv(t)
	cfg := config.Default()
	cfg.Gateway = &config.GatewayConfig{Service: &config.GatewayServiceConfig{Listen: "127.0.0.1:7878"}}
	require.NoError(t, config.Save(paths.DefaultConfig(home), cfg))
	cmd := newGatewayStatusCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--json"})
	require.NoError(t, cmd.Execute())
	var info gatewayInfo
	require.NoError(t, json.Unmarshal(out.Bytes(), &info))
	assert.Equal(t, "127.0.0.1:7878", info.Listen)
	assert.NotNil(t, info.Proxies, "an empty list, not null")
}

func TestGatewayLaunchd_UnitHoldsNoSettings(t *testing.T) {
	home, binary := systemdTestEnv(t)
	f := gatewayServiceFlags{binary: binary, backendCred: []string{"op-sa=OP_SERVICE_ACCOUNT_TOKEN"}}
	spec, err := f.launchdSpec(home)
	require.NoError(t, err)
	plist := spec.render()
	assert.Contains(t, plist, "<string>"+binary+"</string>")
	assert.Contains(t, plist, "<string>gateway</string>")
	assert.Contains(t, plist, "<string>--backend-credential</string>")
	assert.Contains(t, plist, "<string>op-sa=OP_SERVICE_ACCOUNT_TOKEN</string>")
	for _, absent := range []string{"KEYLATCH_GATEWAY_LISTEN", "--allow-source", "--github-mint", "--listen", "10.0.2"} {
		assert.NotContains(t, plist, absent)
	}
	assert.Contains(t, plist, "<key>RunAtLoad</key><true/>")
	assert.Contains(t, plist, "<key>KeepAlive</key><true/>")
	assert.NotContains(t, plist, "ThrottleInterval", "a gateway without a file vault never waits on a keychain prompt")

	f.backendCred = []string{"x=LD_PRELOAD"}
	_, err = f.launchdSpec(home)
	assert.Error(t, err)
}

func TestGatewayLaunchd_SlowsRestartsOnlyForTheFileVault(t *testing.T) {
	home, binary := systemdTestEnv(t)
	f := gatewayServiceFlags{binary: binary}
	for backendName, want := range map[string]bool{"file": true, "keychain": false, "op": false, "": false} {
		cfg := config.Default()
		cfg.Backend = backendName
		require.NoError(t, config.Save(paths.DefaultConfig(home), cfg))
		spec, err := f.launchdSpec(home)
		require.NoError(t, err)
		assert.Equal(t, want, strings.Contains(spec.render(), "<key>ThrottleInterval</key><integer>300</integer>"), backendName)
	}
}

func TestGatewayLaunchd_CarriesTheUnsupportedBackendOptIn(t *testing.T) {
	home, binary := systemdTestEnv(t)
	f := gatewayServiceFlags{binary: binary}

	t.Setenv(backend.AllowUnsupportedEnv, "gcp-sm")
	spec, err := f.launchdSpec(home)
	require.NoError(t, err)
	assert.Contains(t, spec.render(), "<key>EnvironmentVariables</key><dict><key>"+backend.AllowUnsupportedEnv+"</key><string>gcp-sm</string></dict>")

	t.Setenv(backend.AllowUnsupportedEnv, "")
	spec, err = f.launchdSpec(home)
	require.NoError(t, err)
	assert.NotContains(t, spec.render(), "EnvironmentVariables")
}

func TestGatewayStatusSaysWhenTheAuditLogIsOff(t *testing.T) {
	home, _ := systemdTestEnv(t)
	cfg := config.Default()
	cfg.Gateway = &config.GatewayConfig{Service: &config.GatewayServiceConfig{Listen: "127.0.0.1:7878"}}
	require.NoError(t, config.Save(paths.DefaultConfig(home), cfg))
	status := func(args ...string) string {
		cmd := newGatewayStatusCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(args)
		require.NoError(t, cmd.Execute())
		return out.String()
	}
	pidPath := paths.GatewayPID(llmcontext.DefaultLookup)
	require.NoError(t, os.MkdirAll(filepath.Dir(pidPath), 0o700))
	require.NoError(t, os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600))

	assert.Contains(t, status(), "gateway: audit: on")
	var info gatewayInfo
	require.NoError(t, json.Unmarshal([]byte(status("--json")), &info))
	assert.Equal(t, "on", info.Audit)

	// A gateway started with --no-audit leaves its marker while it runs.
	require.NoError(t, os.WriteFile(gatewayNoAuditMarker(llmcontext.DefaultLookup), []byte("no-audit\n"), 0o600))
	assert.Contains(t, status(), "gateway: audit: off (started with --no-audit")
	require.NoError(t, json.Unmarshal([]byte(status("--json")), &info))
	assert.Equal(t, "off", info.Audit)

	// A marker left by a gateway that is gone says nothing.
	require.NoError(t, os.Remove(pidPath))
	assert.Contains(t, status(), "gateway: audit: on")
}
