package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
	"github.com/keylatch/keylatch/internal/testutil"
)

// applyPresenceEnv prepares a gateway that is running, with applyExample
// already applied, and returns what a test needs to watch: the config bytes,
// the service manager and the audit events.
func applyPresenceEnv(t *testing.T, base string) (cfgPath string, mgr *fakeUserManager, events func() []audit.Event) {
	t.Helper()
	home, _ := systemdTestEnv(t)
	mgr = installFakeUserManager(t)
	unitDir := filepath.Join(home, "xdg", "systemd", "user")
	require.NoError(t, os.MkdirAll(unitDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(unitDir, systemdUnitName), []byte("[Unit]\n"), 0o600))
	mgr.outputs["is-active"] = "active\n"
	_, err := runApply(t, "", "-f", writeApplyFile(t, base))
	require.NoError(t, err)
	mgr.calls = nil
	events, _ = capturedAudit(t)
	return paths.DefaultConfig(home), mgr, events
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	return string(b)
}

func applyDecisions(evs []audit.Event) (reasons []any, fields []any) {
	for _, e := range evs {
		if e.Action == audit.ActionPolicyChange && e.Extra["change"] == "gateway.apply" {
			reasons = append(reasons, e.Extra["reason"])
			fields = append(fields, e.Extra["after"])
		}
	}
	return reasons, fields
}

func withoutRestart(mgr *fakeUserManager) bool {
	for _, c := range mgr.calls {
		if len(c) > 1 && c[1] == "restart" {
			return false
		}
	}
	return true
}

const applyLoopback = `{"schema_version": 1, "listen": "127.0.0.1:7878"}`

var applyAdminOff = strings.Replace(applyExample, `"actions": "read"}`, `"actions": "read"}, "allow_admin_permissions": false`, 1)

func TestGatewayApply_CredentialChangeNeedsPresence(t *testing.T) {
	swap := func(old, repl string) func(string) string {
		return func(s string) string {
			require.Contains(t, s, old)
			return strings.Replace(s, old, repl, 1)
		}
	}
	otherConn := `,
    "other-app": {"mint_policy": {"allow_repos": ["octo/app"]}}`
	cases := []struct {
		name   string
		base   string
		edit   func(string) string
		fields string
	}{
		{"allow_source", applyExample, swap(`"10.0.2.9/24"`, `"10.0.2.9/24", "10.0.3.0/24"`), "allow_source"},
		{"allow_any_source", applyLoopback, swap(`"listen": "127.0.0.1:7878"`, `"listen": "10.0.2.2:7878", "allow_any_source": true`), "allow_any_source"},
		{"github_mint", applyExample, func(s string) string {
			s = swap(`"github_mint": "github-app"`, `"github_mint": "other-app"`)(s)
			return swap("    }\n  }\n}", "    }"+otherConn+"\n  }\n}")(s)
		}, "github_mint"},
		{"proxy_static_token", applyExample, swap(`"github_mint"`, `"proxy_static_token": false, "github_mint"`), "proxy_static_token"},
		{"mint policy repos", applyExample, swap(`["octo/app"],
        "permission_ceiling"`, `["octo/app", "octo/tools"],
        "permission_ceiling"`), "mint_policy.allow_repos"},
		{"mint policy ceiling", applyExample, swap(`"contents": "write", "metadata": "read"},
        "max_ttl"`, `"contents": "read", "metadata": "read"},
        "max_ttl"`), "mint_policy.permission_ceiling.contents"},
		{"mint policy ttl", applyExample, swap(`"30m"`, `"20m"`), "mint_policy.max_ttl"},
		{"connection added", applyExample, swap("    }\n  }\n}", "    }"+otherConn+"\n  }\n}"), "connections.other-app"},
		{"proxy listener added", applyExample, swap(`"proxies": [`, `"proxies": [
        {"listen": "10.0.2.2:7880", "installations": [{"owner": "octo", "repositories": ["octo/app"]}]},`), "proxies[10.0.2.2:7880]"},
		{"proxy removed", applyExample, func(s string) string {
			i, j := strings.Index(s, `,
      "proxies"`), strings.LastIndex(s, `]
    }`)
			require.Positive(t, i)
			return s[:i] + "\n" + s[j+1:]
		}, "proxies[10.0.2.2:7879]"},
		{"proxy host", applyExample, swap(`{"listen": "10.0.2.2:7879", "installations"`, `{"listen": "10.0.2.2:7879", "host": "ghe.corp.example", "installations"`), "proxies[10.0.2.2:7879].host"},
		{"allow_private_host", applyPrivateHost, swap(`"allow_private_host": true,`, ``), "allow_private_host"},
		{"installation added", applyExample, swap(`{"owner": "octo", "repositories": ["octo/app", "octo/tools"]},`, `{"owner": "octo", "repositories": ["octo/app", "octo/tools"]},
          {"owner": "third", "repositories": ["third/x"]},`), "installations[third]"},
		{"repository added", applyExample, swap(`"octo/tools"`, `"octo/tools", "octo/more"`), "installations[octo].repositories"},
		{"permission changed", applyExample, swap(`"actions": "read"`, `"actions": "write"`), "installations[otherorg].permissions.actions"},
		{"permission added", applyExample, swap(`"actions": "read"`, `"actions": "read", "issues": "read"`), "installations[otherorg].permissions.issues"},
		{"admin permissions", applyAdminOff, swap(`"actions": "read"}, "allow_admin_permissions": false`, `"actions": "read", "administration": "write"}, "allow_admin_permissions": true`), "allow_admin_permissions"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			testutil.ClearLLMSessionEnv(t)
			cfgPath, mgr, events := applyPresenceEnv(t, tc.base)
			before := readFile(t, cfgPath)
			variant := writeApplyFile(t, tc.edit(tc.base))

			presencetest.Decline(t)
			out, err := runApplyAsIs(t, "", "-f", variant)
			require.Error(t, err, out)
			assert.Equal(t, before, readFile(t, cfgPath), "a refused change writes nothing")
			assert.Empty(t, mgr.calls, "and restarts nothing")
			reasons, fields := applyDecisions(events())
			assert.Equal(t, []any{"no_presence"}, reasons)
			assert.Contains(t, fields[0], tc.fields)

			presencetest.Approve(t)
			out, err = runApplyAsIs(t, "", "-f", variant)
			require.NoError(t, err, out)
			assert.NotEqual(t, before, readFile(t, cfgPath))
			assert.False(t, withoutRestart(mgr), "the running gateway is restarted after the write")
			reasons, fields = applyDecisions(events())
			assert.Equal(t, []any{"no_presence", "granted"}, reasons)
			assert.Contains(t, fields[1], tc.fields)
		})
	}
}

func TestGatewayApply_AgentSessionIsRefusedBeforeAsking(t *testing.T) {
	cfgPath, mgr, events := applyPresenceEnv(t, applyExample)
	before := readFile(t, cfgPath)
	asked := presencetest.Record(t)
	caSetLLMSession(t)

	f := writeApplyFile(t, strings.Replace(applyExample, `"contents": "write", "metadata"`, `"contents": "read", "metadata"`, 1))
	_, err := runApplyAsIs(t, "", "-f", f)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "an AI session cannot do")
	assert.Contains(t, err.Error(), "yourself in a terminal")
	assert.Empty(t, *asked, "an agent is not offered the prompt")
	assert.Equal(t, before, readFile(t, cfgPath))
	assert.Empty(t, mgr.calls)

	evs := events()
	reasons, fields := applyDecisions(evs)
	assert.Equal(t, []any{"ai_session"}, reasons)
	assert.Contains(t, fields[0], "permission_ceiling.contents")
	assert.Contains(t, actions(evs), audit.ActionPresenceDecision)
	for _, e := range evs {
		assert.Empty(t, e.Extra["digest"], "refused before anything was approved")
		assert.Equal(t, audit.OutcomeDenied, e.Outcome)
	}
}

func TestGatewayApply_NeedsNoPresenceWithoutACredentialChange(t *testing.T) {
	cases := map[string]struct {
		edit    func(string) string
		changed bool
		reason  string
	}{
		"identical file":         {func(s string) string { return s }, false, ""},
		"reordered and reformat": {reformatApplyExample, false, ""},
		"listen address only":    {func(s string) string { return strings.Replace(s, `"10.0.2.2:7878"`, `"10.0.2.3:7878"`, 1) }, true, "not_needed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfgPath, mgr, events := applyPresenceEnv(t, applyExample)
			before := readFile(t, cfgPath)
			asked := presencetest.Record(t)
			caSetLLMSession(t) // would be refused if a presence proof were wanted

			out, err := runApplyAsIs(t, "", "-f", writeApplyFile(t, tc.edit(applyExample)))
			require.NoError(t, err, out)
			assert.Empty(t, *asked)
			reasons, _ := applyDecisions(events())
			if !tc.changed {
				assert.Equal(t, before, readFile(t, cfgPath))
				assert.Contains(t, out, "no changes")
				assert.Empty(t, reasons, "nothing happened, nothing to record")
				return
			}
			assert.NotEqual(t, before, readFile(t, cfgPath))
			assert.Equal(t, []any{tc.reason}, reasons)
			assert.False(t, withoutRestart(mgr))
		})
	}
}

// reformatApplyExample is applyExample with its keys and list members in
// another order, its permissions listed differently and its whitespace changed.
func reformatApplyExample(string) string {
	return `{"connections":{"github-app":{"proxies":[{"installations":[
{"permissions":{"actions":"read","metadata":"read","pull_requests":"write","contents":"write"},"repositories":["otherorg/service"],"owner":"otherorg"},
{"repositories":["octo/tools","octo/app"],"owner":"octo"}],"listen":"10.0.2.2:7879"}],
"mint_policy":{"max_ttl":"30m","permission_ceiling":{"metadata":"read","contents":"write"},"allow_repos":["octo/app"]}}},
"github_mint":"github-app","allow_source":["10.0.2.9/24"],"listen":"10.0.2.2:7878","schema_version":1}`
}

func TestGatewayApply_DryRunNeverAsks(t *testing.T) {
	cfgPath, mgr, events := applyPresenceEnv(t, applyExample)
	before := readFile(t, cfgPath)
	asked := presencetest.Record(t)
	for _, agent := range []bool{false, true} {
		if agent {
			caSetLLMSession(t)
		}
		out, err := runApplyAsIs(t, "", "-f", writeApplyFile(t, strings.Replace(applyExample, `"30m"`, `"20m"`, 1)), "--dry-run")
		require.NoError(t, err)
		assert.Contains(t, out, "dry run")
		assert.Contains(t, out, "mint_policy.max_ttl")
	}
	assert.Empty(t, *asked)
	assert.Equal(t, before, readFile(t, cfgPath))
	assert.Empty(t, mgr.calls)
	assert.Empty(t, events(), "a dry run records no decision")
}

func TestGatewayApply_AuditNamesFieldsNeverValues(t *testing.T) {
	testutil.ClearLLMSessionEnv(t)
	_, _, events := applyPresenceEnv(t, applyExample)
	presencetest.Approve(t)
	_, err := runApplyAsIs(t, "", "-f", writeApplyFile(t, strings.Replace(applyExample, `"otherorg/service"`, `"otherorg/secretrepo"`, 1)))
	require.NoError(t, err)
	for _, e := range events() {
		if e.Action != audit.ActionPolicyChange {
			continue
		}
		assert.Contains(t, e.Extra["after"], "installations[otherorg].repositories")
		assert.NotContains(t, e.Extra["after"], "secretrepo")
		assert.NotContains(t, e.Extra["reason"], "secretrepo")
	}
}
