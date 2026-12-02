package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
	"github.com/keylatch/keylatch/internal/testutil"
)

const applyExample = `{
  "schema_version": 1,
  "listen": "10.0.2.2:7878",
  "allow_source": ["10.0.2.9/24"],
  "github_mint": "github-app",
  "connections": {
    "github-app": {
      "mint_policy": {
        "allow_repos": ["octo/app"],
        "permission_ceiling": {"contents": "write", "metadata": "read"},
        "max_ttl": "30m"
      },
      "proxies": [
        {"listen": "10.0.2.2:7879", "installations": [
          {"owner": "octo", "repositories": ["octo/app", "octo/tools"]},
          {"owner": "otherorg", "repositories": ["otherorg/service"],
           "permissions": {"contents": "write", "pull_requests": "write", "metadata": "read", "actions": "read"}}
        ]}
      ]
    }
  }
}`

// runApply runs apply as a human at a terminal who approves what is asked.
func runApply(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	testutil.ClearLLMSessionEnv(t)
	presencetest.Approve(t)
	return runApplyAsIs(t, stdin, args...)
}

// runApplyAsIs runs apply under whatever presence and session the test set up.
func runApplyAsIs(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := newGatewayApplyCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func writeApplyFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "gateway.json")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestGatewayApply_WritesConfigAndIsIdempotent(t *testing.T) {
	home, _ := systemdTestEnv(t)
	mgr := installFakeUserManager(t)
	f := writeApplyFile(t, applyExample)

	out, err := runApply(t, "", "-f", f)
	require.NoError(t, err)
	assert.Contains(t, out, `+ listen = "10.0.2.2:7878"`)
	assert.Contains(t, out, `+ connections.github-app.proxies[10.0.2.2:7879].installations[otherorg].permissions.actions = "read"`)
	assert.Contains(t, out, "no systemd unit installed")
	assert.Empty(t, mgr.calls, "nothing to restart without a unit")

	cfg := loadOperatorCfg(t, home)
	svc := cfg.Gateway.Service
	assert.Equal(t, "10.0.2.2:7878", svc.Listen)
	assert.Equal(t, []string{"10.0.2.0/24"}, svc.AllowSource, "canonical CIDR")
	assert.Equal(t, "github-app", svc.GitHubMint)
	gh := cfg.Connections["github-app"]
	assert.Equal(t, 1800, gh.Mint.GitHubApp.MaxTTL)
	require.Len(t, gh.Proxy.GitHub, 1)
	assert.Len(t, gh.Proxy.GitHub[0].Installations, 2)

	before, err := os.ReadFile(paths.DefaultConfig(home))
	require.NoError(t, err)
	out, err = runApply(t, "", "-f", f)
	require.NoError(t, err)
	assert.Equal(t, "gateway apply: no changes\n", out)
	after, err := os.ReadFile(paths.DefaultConfig(home))
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after), "a second run writes nothing")
}

func TestGatewayApply_RemovesWhatTheFileOmits(t *testing.T) {
	home, _ := systemdTestEnv(t)
	installFakeUserManager(t)
	_, err := runApply(t, "", "-f", writeApplyFile(t, applyExample))
	require.NoError(t, err)

	// Another connection's proxy, and a setting apply does not manage.
	cfg := loadOperatorCfg(t, home)
	cfg.Connections["old-app"] = config.ConnectionPolicy{
		Mint:  &config.MintPolicy{GitHubApp: &config.GitHubAppMintPolicy{}},
		Proxy: &config.ProxyPolicy{GitHub: []config.GitHubProxyPolicy{{Listen: "10.0.2.2:7880", Installations: []config.GitHubInstallationPolicy{{Owner: "gone", Repositories: []string{"gone/x"}}}}}},
	}
	cfg.Gateway.MaxBody = 4096
	require.NoError(t, config.Save(paths.DefaultConfig(home), cfg))

	smaller := strings.Replace(applyExample, `,
          {"owner": "otherorg", "repositories": ["otherorg/service"],
           "permissions": {"contents": "write", "pull_requests": "write", "metadata": "read", "actions": "read"}}`, "", 1)
	require.NotEqual(t, applyExample, smaller)
	out, err := runApply(t, "", "-f", writeApplyFile(t, smaller), "--dry-run")
	require.NoError(t, err)
	assert.Contains(t, out, "- connections.github-app.proxies[10.0.2.2:7879].installations[otherorg].repositories")
	assert.Contains(t, out, "- connections.old-app.proxies[10.0.2.2:7880].host")
	assert.Contains(t, out, "dry run")
	assert.NotNil(t, loadOperatorCfg(t, home).Connections["old-app"].Proxy, "dry run writes nothing")

	_, err = runApply(t, "", "-f", writeApplyFile(t, smaller))
	require.NoError(t, err)
	cfg = loadOperatorCfg(t, home)
	assert.Len(t, cfg.Connections["github-app"].Proxy.GitHub[0].Installations, 1)
	assert.Nil(t, cfg.Connections["old-app"].Proxy, "listeners of connections not in the file are removed")
	assert.NotNil(t, cfg.Connections["old-app"].Mint.GitHubApp, "the mint policy of an unlisted connection is kept")
	assert.Equal(t, int64(4096), cfg.Gateway.MaxBody, "unmanaged settings are kept")
}

func TestGatewayApply_RestartsAnActiveUnit(t *testing.T) {
	home, _ := systemdTestEnv(t)
	mgr := installFakeUserManager(t)
	unitDir := filepath.Join(home, "xdg", "systemd", "user")
	require.NoError(t, os.MkdirAll(unitDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(unitDir, systemdUnitName), []byte("[Unit]\n"), 0o600))

	mgr.outputs["is-active"] = "inactive\n"
	out, err := runApply(t, "", "-f", writeApplyFile(t, applyExample))
	require.NoError(t, err)
	assert.Contains(t, out, "is not running")
	assert.NotContains(t, mgr.calls, []string{"systemctl", "restart", systemdUnitName})

	mgr.outputs["is-active"] = "active\n"
	out, err = runApply(t, "", "-f", writeApplyFile(t, strings.Replace(applyExample, `"30m"`, `"20m"`, 1)))
	require.NoError(t, err)
	assert.Contains(t, out, "restarted "+systemdUnitName)
	assert.Contains(t, mgr.calls, []string{"systemctl", "restart", systemdUnitName})

	mgr.calls = nil
	out, err = runApply(t, "", "-f", writeApplyFile(t, strings.Replace(applyExample, `"30m"`, `"20m"`, 1)))
	require.NoError(t, err)
	assert.Contains(t, out, "no changes")
	assert.Empty(t, mgr.calls, "no change, no restart")

	_, err = runApply(t, "", "-f", writeApplyFile(t, applyExample), "--no-restart")
	require.NoError(t, err)
	assert.NotContains(t, mgr.calls, []string{"systemctl", "restart", systemdUnitName})
}

func TestGatewayApply_Refusals(t *testing.T) {
	home, _ := systemdTestEnv(t)
	installFakeUserManager(t)
	cases := map[string]struct{ body, want string }{
		"no version":      {`{"listen": "127.0.0.1:7878"}`, "schema_version"},
		"future version":  {`{"schema_version": 2}`, "schema_version"},
		"unknown key":     {`{"schema_version": 1, "lisen": "10.0.2.2:7878"}`, "lisen"},
		"wildcard":        {`{"schema_version": 1, "listen": "0.0.0.0:7878", "allow_any_source": true}`, "every interface"},
		"open listen":     {`{"schema_version": 1, "listen": "10.0.2.2:7878"}`, "allow_source"},
		"bare repo":       {`{"schema_version": 1, "connections": {"g": {"proxies": [{"listen": "127.0.0.1:7879", "installations": [{"owner": "octo", "repositories": ["app"]}]}]}}}`, "repositories"},
		"foreign repo":    {`{"schema_version": 1, "connections": {"g": {"proxies": [{"listen": "127.0.0.1:7879", "installations": [{"owner": "octo", "repositories": ["evil/app"]}]}]}}}`, "another owner"},
		"admin":           {`{"schema_version": 1, "connections": {"g": {"proxies": [{"listen": "127.0.0.1:7879", "installations": [{"owner": "octo", "repositories": ["octo/app"], "permissions": {"administration": "write"}}]}]}}}`, "allow_admin_permissions"},
		"mint elsewhere":  {`{"schema_version": 1, "github_mint": "nope"}`, "not one of the connections"},
		"proxy no source": {`{"schema_version": 1, "connections": {"g": {"proxies": [{"listen": "10.0.2.2:7879", "installations": [{"owner": "octo", "repositories": ["octo/app"]}]}]}}}`, "allow_source is required"},
		"same address":    {`{"schema_version": 1, "listen": "10.0.2.2:7878", "allow_source": ["10.0.2.0/24"], "connections": {"g": {"proxies": [{"listen": "10.0.2.2:7878", "installations": [{"owner": "octo", "repositories": ["octo/app"]}]}]}}}`, "gateway's own"},
		"bad ttl":         {`{"schema_version": 1, "connections": {"g": {"mint_policy": {"max_ttl": "2h"}}}}`, "max_ttl"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := runApply(t, "", "-f", writeApplyFile(t, tc.body))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
	_, statErr := os.Stat(paths.DefaultConfig(home))
	assert.True(t, os.IsNotExist(statErr), "a refused file writes nothing")
}

func TestGatewayApply_Stdin(t *testing.T) {
	home, _ := systemdTestEnv(t)
	installFakeUserManager(t)
	_, err := runApply(t, applyExample, "-f", "-")
	require.NoError(t, err)
	assert.Equal(t, "10.0.2.2:7878", loadOperatorCfg(t, home).Gateway.Service.Listen)
}

// What the imperative verbs build, export prints, and apply of that export
// changes nothing: the migration path from `gateway config` to `apply`.
func TestGatewayConfigExport_RoundTripsThroughApply(t *testing.T) {
	systemdTestEnv(t)
	installFakeUserManager(t)
	for _, args := range [][]string{
		{"set", "--listen", "10.0.2.2:7878", "--allow-source", "10.0.2.0/24", "--github-mint", "github-app"},
		{"set-mint-policy", "--connection", "github-app", "--allow-repo", "octo/app", "--max-ttl", "45m", "--caller", "service"},
		{"add-proxy", "--connection", "github-app", "--listen", "10.0.2.2:7879", "--owner", "octo", "--repo", "app"},
		{"add-proxy", "--connection", "github-app", "--listen", "10.0.2.2:7879", "--owner", "otherorg", "--repo", "service", "--permission", "actions=read"},
	} {
		_, err := runGatewayConfig(t, args...)
		require.NoError(t, err, args)
	}
	exported, err := runGatewayConfig(t, "export")
	require.NoError(t, err)
	var f map[string]any
	require.NoError(t, json.Unmarshal([]byte(exported), &f))
	assert.EqualValues(t, 1, f["schema_version"])
	_, err = parseApplyFile([]byte(exported))
	require.NoError(t, err, "export matches the schema")

	out, err := runApply(t, exported, "-f", "-")
	require.NoError(t, err)
	assert.Equal(t, "gateway apply: no changes\n", out)
}

// After apply, the installer needs only the backend credential; the gateway's
// settings are not installer flags.
func TestGatewaySystemdInstall_AfterApplyNeedsOnlyTheBackendCredential(t *testing.T) {
	home, binary := systemdTestEnv(t)
	installFakeUserManager(t)
	_, err := runApply(t, applyExample, "-f", "-")
	require.NoError(t, err)

	cred := filepath.Join(home, "gw", "op-sa.cred")
	out, err := runSystemd(t, "print", "--binary", binary, "--backend-credential", "op-sa=OP_SERVICE_ACCOUNT_TOKEN:"+cred)
	require.NoError(t, err)
	assert.Contains(t, out, "ExecStart="+binary+" gateway up --backend-credential op-sa=OP_SERVICE_ACCOUNT_TOKEN\n")

	for _, flag := range []string{"--listen", "--allow-source", "--allow-any-source", "--github-mint"} {
		_, err = runSystemd(t, "print", "--binary", binary, flag, "10.0.2.2:7878")
		require.Error(t, err, flag)
		assert.Contains(t, err.Error(), "unknown flag", flag)
	}
}

const applyPrivateHost = `{
  "schema_version": 1,
  "listen": "10.0.2.2:7878",
  "allow_source": ["10.0.2.0/24"],
  "connections": {
    "github-app": {
      "mint_policy": {"allow_repos": ["octo/app"], "permission_ceiling": {"contents": "write", "metadata": "read"}},
      "proxies": [
        {"listen": "10.0.2.2:7879", "host": "ghe.corp.example", "allow_private_host": true,
         "installations": [{"owner": "octo", "repositories": ["octo/app"]}]}
      ]
    }
  }
}`

func TestGatewayApply_AllowPrivateHost(t *testing.T) {
	home, _ := systemdTestEnv(t)
	installFakeUserManager(t)

	f, err := parseApplyFile([]byte(applyPrivateHost))
	require.NoError(t, err, "the schema accepts allow_private_host")
	require.Len(t, f.Connections["github-app"].Proxies, 1)
	assert.True(t, f.Connections["github-app"].Proxies[0].AllowPrivateHost)

	cfg, err := applyToConfig(config.Config{}, f)
	require.NoError(t, err)
	assert.True(t, cfg.Connections["github-app"].Proxy.GitHub[0].AllowPrivateHost)
	assert.Contains(t, managedLines(cfg), `connections.github-app.proxies[10.0.2.2:7879].allow_private_host = true`)

	out, err := runApply(t, "", "-f", writeApplyFile(t, applyPrivateHost))
	require.NoError(t, err)
	assert.Contains(t, out, `+ connections.github-app.proxies[10.0.2.2:7879].allow_private_host = true`)
	assert.True(t, loadOperatorCfg(t, home).Connections["github-app"].Proxy.GitHub[0].AllowPrivateHost)

	exported, err := runGatewayConfig(t, "export")
	require.NoError(t, err)
	assert.Contains(t, exported, `"allow_private_host": true`)
	out, err = runApply(t, exported, "-f", "-")
	require.NoError(t, err)
	assert.Equal(t, "gateway apply: no changes\n", out, "export then apply is a round trip")
}

func TestGatewayApply_AllowPrivateHostIsRefusedWhereItCannotApply(t *testing.T) {
	systemdTestEnv(t)
	installFakeUserManager(t)
	for _, host := range []string{"github.com", "octocorp.ghe.com", "ghe.com", "10.1.2.3"} {
		body := strings.Replace(applyPrivateHost, `"ghe.corp.example"`, `"`+host+`"`, 1)
		_, err := runApply(t, "", "-f", writeApplyFile(t, body))
		require.Error(t, err, host)
	}
}
