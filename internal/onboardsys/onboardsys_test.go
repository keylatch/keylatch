package onboardsys

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/bootstrap"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
)

// fakeMachine returns a System whose tools are the ones named in tools, each
// answering with the given output (an empty string and a nil error succeeds).
func fakeMachine(t *testing.T, tools map[string]toolAnswer) *System {
	t.Helper()
	cfgDir := t.TempDir()
	env := func(k string) string {
		if k == "KEYLATCH_CONFIG_DIR" {
			return cfgDir
		}
		return ""
	}
	s := New(env, nil, nil)
	s.lookPath = func(name string) (string, error) {
		if _, ok := tools[name]; ok {
			return "/usr/bin/" + name, nil
		}
		return "", exec.ErrNotFound
	}
	s.run = func(_ context.Context, name string, _ []string, _ ...string) ([]byte, error) {
		a := tools[filepath.Base(name)]
		return []byte(a.out), a.err
	}
	return s
}

type toolAnswer struct {
	out string
	err error
}

func TestVaultStates_ThreeVaultsInOrder(t *testing.T) {
	s := fakeMachine(t, map[string]toolAnswer{
		"op": {err: errors.New("not signed in")},
		"bw": {out: `{"status":"unlocked"}`},
	})
	got := s.VaultStates(context.Background())
	require.Len(t, got, 3)
	assert.Equal(t, []string{"keychain", "1password", "bitwarden"}, []string{got[0].ID, got[1].ID, got[2].ID})
	assert.Equal(t, VaultState{ID: "keychain", Installed: true, SignedIn: true}, got[0])
	assert.Equal(t, VaultState{ID: "1password", Installed: true, SignedIn: false}, got[1])
	assert.Equal(t, VaultState{ID: "bitwarden", Installed: true, SignedIn: true}, got[2])
}

func TestVaultStates_MissingToolsAndLockedBitwarden(t *testing.T) {
	got := fakeMachine(t, nil).VaultStates(context.Background())
	assert.False(t, got[1].Installed)
	assert.False(t, got[2].Installed)
	assert.True(t, got[0].Installed, "the OS keychain has no tool to install")

	got = fakeMachine(t, map[string]toolAnswer{"bw": {out: `{"status":"locked"}`}}).VaultStates(context.Background())
	assert.True(t, got[2].Installed)
	assert.False(t, got[2].SignedIn)

	got = fakeMachine(t, map[string]toolAnswer{"bw": {out: `not json`}}).VaultStates(context.Background())
	assert.False(t, got[2].SignedIn)
}

func TestConfiguredVault_ReadsTheConfigFile(t *testing.T) {
	s := fakeMachine(t, nil)
	assert.Empty(t, s.ConfiguredVault(), "no config file")
	for backend, want := range map[string]string{"keychain": "keychain", "op": "1password", "bw": "bitwarden", "file": ""} {
		cfg := config.Default()
		cfg.Backend = backend
		require.NoError(t, config.Save(paths.Config(s.lookup()), cfg))
		assert.Equal(t, want, s.ConfiguredVault(), backend)
		vault := s.VaultStates(context.Background())
		for _, v := range vault {
			assert.Equal(t, v.ID == want, v.Configured, backend+" "+v.ID)
		}
	}
}

func TestChooseVault_FailuresAreCatalogueErrorsWithTheNextCommand(t *testing.T) {
	ctx := context.Background()
	s := fakeMachine(t, map[string]toolAnswer{"bw": {out: `{"status":"unauthenticated"}`}})

	err := s.ChooseVault(ctx, "lastpass")
	require.ErrorIs(t, err, onboarding.ErrVaultUnknown)

	err = s.ChooseVault(ctx, "1password")
	require.ErrorIs(t, err, onboarding.ErrVaultNotFound, "op is not installed")

	err = s.ChooseVault(ctx, "bitwarden")
	require.ErrorIs(t, err, onboarding.ErrVaultLocked, "bw is not signed in")
	next, ok := onboarding.NextOf(err)
	assert.True(t, ok)
	assert.NotEmpty(t, next)

	old := bootstrap.ProbeOSKeychain
	t.Cleanup(func() { bootstrap.ProbeOSKeychain = old })
	bootstrap.ProbeOSKeychain = func(context.Context) error { return errors.New("no secret service: 5ecret-cause-detail") }
	err = s.ChooseVault(ctx, "keychain")
	require.ErrorIs(t, err, onboarding.ErrKeychainUnavailable)
	var n *onboarding.NextStepError
	require.ErrorAs(t, err, &n)
	assert.NotContains(t, n.Public().Message, "5ecret-cause-detail")
	assert.Empty(t, s.ConfiguredVault(), "a failed choice writes no configuration")
}

func TestInstallBroker(t *testing.T) {
	ctx := context.Background()
	newSys := func() (*System, *[]string) {
		var ran []string
		s := fakeMachine(t, nil)
		s.CLIPath = func() (string, error) { return "/opt/keylatch/keylatch", nil }
		s.trusted = func(p string) (string, string, bool) { return p, "abc", true }
		up := false
		s.installed = func() bool { return up }
		s.elevate = func(_ context.Context, exe, _ string) error { ran = append(ran, exe); up = true; return nil }
		return s, &ran
	}

	t.Run("elevates the trusted program once", func(t *testing.T) {
		s, ran := newSys()
		require.NoError(t, s.InstallBroker(ctx))
		assert.Equal(t, []string{"/opt/keylatch/keylatch"}, *ran)
		require.NoError(t, s.InstallBroker(ctx), "already installed")
		assert.Len(t, *ran, 1)
	})
	t.Run("platform that cannot run it", func(t *testing.T) {
		s, ran := newSys()
		s.BrokerPlatform = func() error { return errors.New("no systemd") }
		require.ErrorIs(t, s.InstallBroker(ctx), onboarding.ErrBrokerUnavailable)
		assert.Empty(t, *ran)
	})
	t.Run("program other users can change", func(t *testing.T) {
		s, ran := newSys()
		s.trusted = func(string) (string, string, bool) { return "", "", false }
		require.ErrorIs(t, s.InstallBroker(ctx), onboarding.ErrBrokerInstallFailed)
		assert.Empty(t, *ran, "nothing runs with administrator rights")
	})
	t.Run("no program bundled", func(t *testing.T) {
		s, ran := newSys()
		s.CLIPath = nil
		require.ErrorIs(t, s.InstallBroker(ctx), onboarding.ErrBrokerInstallFailed)
		assert.Empty(t, *ran)
	})
	t.Run("prompt dismissed", func(t *testing.T) {
		s, _ := newSys()
		s.elevate = func(context.Context, string, string) error { return errors.New("dismissed") }
		err := s.InstallBroker(ctx)
		require.ErrorIs(t, err, onboarding.ErrBrokerInstallFailed)
		var n *onboarding.NextStepError
		require.ErrorAs(t, err, &n)
		assert.NotContains(t, n.Public().Message, "dismissed")
	})
	t.Run("install ends without a running broker", func(t *testing.T) {
		s, _ := newSys()
		s.elevate = func(context.Context, string, string) error { return nil }
		require.ErrorIs(t, s.InstallBroker(ctx), onboarding.ErrBrokerInstallFailed)
	})
}

func TestAgents_DetectDryRunAndInstall(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".claude"), 0o700))

	s := fakeMachine(t, nil)
	s.CLIPath = func() (string, error) { return filepath.Join(home, "bin", "keylatch"), nil }
	byID := func() map[string]Agent {
		m := map[string]Agent{}
		for _, a := range s.Agents() {
			m[a.ID] = a
		}
		return m
	}
	require.Contains(t, byID(), "claude-code")
	assert.True(t, byID()["claude-code"].Present)
	assert.False(t, byID()["claude-code"].Installed)
	assert.False(t, s.AgentInstalled())

	ctx := context.Background()
	res, err := s.InstallAgents(ctx, []string{"claude-code"}, true)
	require.NoError(t, err)
	require.Len(t, res, 1)
	assert.True(t, res[0].Changed)
	assert.False(t, res[0].Written, "a dry run writes nothing")
	assert.NotEmpty(t, res[0].Diffs, "the change is shown as a diff")
	assert.False(t, s.AgentInstalled())

	res, err = s.InstallAgents(ctx, []string{"claude-code"}, false)
	require.NoError(t, err)
	assert.True(t, res[0].Written)
	assert.True(t, byID()["claude-code"].Installed)
	assert.True(t, s.AgentInstalled(), "a re-run sees the agent as done")

	res, err = s.InstallAgents(ctx, []string{"claude-code"}, false)
	require.NoError(t, err)
	assert.False(t, res[0].Changed, "installing again changes nothing")
}

func TestInstallAgents_Errors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	s := fakeMachine(t, nil)
	ctx := context.Background()

	_, err := s.InstallAgents(ctx, nil, false)
	require.ErrorIs(t, err, onboarding.ErrNoAgents)
	_, err = s.InstallAgents(ctx, []string{"not-an-agent"}, false)
	require.ErrorIs(t, err, onboarding.ErrNoAgents)

	s.CLIPath = func() (string, error) { return "", errors.New("no program") }
	_, err = s.InstallAgents(ctx, []string{"claude-code"}, false)
	require.ErrorIs(t, err, onboarding.ErrAgentSetupFailed)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	s.CLIPath = nil
	_, err = s.InstallAgents(cancelled, []string{"claude-code"}, false)
	require.ErrorIs(t, err, onboarding.ErrAgentSetupFailed)
}

func TestRunCheck_SummarisesDoctor(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	s := fakeMachine(t, nil)
	c, err := s.RunCheck(context.Background())
	require.NoError(t, err)
	assert.Positive(t, c.Total)
	assert.LessOrEqual(t, c.Passed, c.Total)
	assert.NotNil(t, c.Problems)
	for _, p := range c.Problems {
		assert.NotContains(t, p.Detail, home, "paths are redacted")
	}
}
