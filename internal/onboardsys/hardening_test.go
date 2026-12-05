package onboardsys

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/registry"
)

func TestChooseVault_AnotherVaultIsAlreadySet(t *testing.T) {
	s := fakeMachine(t, map[string]toolAnswer{"bw": {out: `{"status":"unlocked"}`}})
	cfg := config.Default()
	cfg.Backend = "op"
	require.NoError(t, config.Save(paths.Config(s.lookup()), cfg))

	err := s.ChooseVault(context.Background(), "bitwarden")

	require.ErrorIs(t, err, onboarding.ErrVaultAlreadySet)
	assert.Equal(t, "1password", s.ConfiguredVault(), "the configured vault is left alone")
}

func TestVaultTools_RunByTheirAbsolutePathWithAMinimalEnvironment(t *testing.T) {
	var path string
	var env []string
	s := fakeMachine(t, map[string]toolAnswer{"op": {}})
	base := s.lookup()
	s.Env = func(k string) string {
		switch k {
		case "HOME":
			return "/home/me"
		case "OP_SERVICE_ACCOUNT_TOKEN":
			return "service-token"
		case "KEYLATCH_CONFIG_DIR":
			return base(k)
		case "AWS_SECRET_ACCESS_KEY":
			return "unrelated"
		}
		return ""
	}
	s.run = func(_ context.Context, name string, e []string, _ ...string) ([]byte, error) {
		path, env = name, e
		return nil, nil
	}
	s.VaultStates(context.Background())

	assert.Equal(t, "/usr/bin/op", path)
	assert.ElementsMatch(t, []string{"HOME=/home/me", "OP_SERVICE_ACCOUNT_TOKEN=service-token"}, env)
}

func TestInstallBroker_OneAtATimeAndAPauseAfterAFailure(t *testing.T) {
	now := time.Unix(1000, 0)
	s := fakeMachine(t, nil)
	s.CLIPath = func() (string, error) { return "/opt/keylatch/keylatch", nil }
	s.trusted = func(p string) (string, string, bool) { return p, "abc", true }
	s.clock = func() time.Time { return now }
	s.installed = func() bool { return false }
	release := make(chan struct{})
	entered := make(chan struct{})
	s.elevate = func(context.Context, string, string) error {
		close(entered)
		<-release
		return errors.New("declined")
	}
	first := make(chan error, 1)
	go func() { first <- s.InstallBroker(context.Background()) }()
	<-entered

	require.ErrorIs(t, s.InstallBroker(context.Background()), onboarding.ErrBrokerBusy)
	close(release)
	require.ErrorIs(t, <-first, onboarding.ErrBrokerInstallFailed)

	require.ErrorIs(t, s.InstallBroker(context.Background()), onboarding.ErrBrokerCooldown)
	now = now.Add(brokerCooldown + time.Second)
	s.elevate = func(context.Context, string, string) error { return errors.New("declined") }
	require.ErrorIs(t, s.InstallBroker(context.Background()), onboarding.ErrBrokerInstallFailed, "asking is allowed again after the pause")
}

func TestReviewDiff_KeepsChangedLinesRedactedAndBounded(t *testing.T) {
	token := "Bearer " + strings.Repeat("a1", 20)
	diff := "--- a/settings.json\n+++ b/settings.json\n@@ -1,3 +1,3 @@\n context line\n-old\n+new " + token + "\n"

	got := ReviewDiff(diff)

	assert.Equal(t, "-old\n+new [REDACTED:bearer-token]", got)
	long := ReviewDiff(strings.Repeat("+x\n", 1000))
	assert.LessOrEqual(t, strings.Count(long, "\n"), maxDiffLines)
	assert.Contains(t, long, "not shown")
}

// runnableProvider returns a catalog provider the test request can be sent for.
func runnableProvider(t *testing.T) string {
	t.Helper()
	for _, tmpl := range registry.List() {
		if _, ok := TryCommand(tmpl.Provider, func(string) string { return "" }); ok {
			return tmpl.Provider
		}
	}
	t.Fatal("no catalog provider has a test request")
	return ""
}

func TestTry(t *testing.T) {
	provider := runnableProvider(t)
	newSys := func(allow, approval bool, out string, runErr error) (*System, *[]string) {
		var ran []string
		s := fakeMachine(t, nil)
		s.CLIPath = func() (string, error) { return "/opt/keylatch/keylatch", nil }
		s.installed = func() bool { return false }
		s.decide = func(context.Context, string, string) enforce.Decision {
			return enforce.Decision{Allow: allow, ApprovalRequired: approval}
		}
		s.runCLI = func(_ context.Context, exe string, args []string, w *limitWriter) error {
			ran = append([]string{exe}, args...)
			_, _ = w.Write([]byte(out))
			return runErr
		}
		return s, &ran
	}
	ctx := context.Background()

	t.Run("sends the request through keylatch and reports only the status", func(t *testing.T) {
		s, ran := newSys(true, false, "a banner line\n200", nil)
		res, err := s.Try(ctx, provider)
		require.NoError(t, err)
		assert.True(t, res.OK)
		assert.Equal(t, 200, res.HTTP)
		assert.Equal(t, []string{"/opt/keylatch/keylatch", "run", provider, "--", "curl"}, (*ran)[:5])
	})
	t.Run("a refused policy runs nothing and names the command", func(t *testing.T) {
		s, ran := newSys(false, false, "", nil)
		_, err := s.Try(ctx, provider)
		require.ErrorIs(t, err, onboarding.ErrTryPolicy)
		assert.Empty(t, *ran)
	})
	t.Run("a provider with no generic request", func(t *testing.T) {
		s, ran := newSys(true, false, "", nil)
		_, err := s.Try(ctx, "no-such-provider")
		require.ErrorIs(t, err, onboarding.ErrTryNotRunnable)
		assert.Empty(t, *ran)
	})
	t.Run("a failed request keeps its cause out of the answer", func(t *testing.T) {
		s, _ := newSys(true, false, "401", errors.New("exit status 22: secret-detail"))
		res, err := s.Try(ctx, provider)
		require.ErrorIs(t, err, onboarding.ErrTryFailed)
		assert.False(t, res.OK)
		assert.Equal(t, 401, res.HTTP)
		var n *onboarding.NextStepError
		require.ErrorAs(t, err, &n)
		assert.NotContains(t, n.Public().Message, "secret-detail")
	})
}

func TestChooseVault_AnyOtherBackendIsAlreadySet(t *testing.T) {
	for _, backend := range []string{"file", "aws-sm", "vault"} {
		t.Run(backend, func(t *testing.T) {
			s := fakeMachine(t, nil)
			cfg := config.Default()
			cfg.Backend = backend
			require.NoError(t, config.Save(paths.Config(s.lookup()), cfg))

			err := s.ChooseVault(context.Background(), "keychain")

			require.ErrorIs(t, err, onboarding.ErrVaultAlreadySet)
			assert.Contains(t, err.Error(), backend, "the message names the current backend")
		})
	}
}

func TestChooseVault_UnreadableConfigIsNotReplaced(t *testing.T) {
	s := fakeMachine(t, nil)
	path := paths.Config(s.lookup())
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))

	err := s.ChooseVault(context.Background(), "keychain")

	require.ErrorIs(t, err, onboarding.ErrConfigUnreadable)
	got, rerr := os.ReadFile(path) //nolint:gosec // a test file
	require.NoError(t, rerr)
	assert.Equal(t, "{not json", string(got), "nothing was written over it")
}

func TestSigningRequirement_ComesFromTheBuildNotTheProgram(t *testing.T) {
	assert.Equal(t, "", signingRequirement(""), "an unstamped build checks nothing")
	assert.Equal(t, "", signingRequirement(`ABCDE12345" or anchor apple`), "a team id with quotes is not used")
	req := signingRequirement("ABCDE12345")
	assert.Contains(t, req, `certificate leaf[subject.OU] = "ABCDE12345"`)

	shipped, err := os.ReadFile("../../packaging/macos/designated.req")
	require.NoError(t, err)
	want := strings.ReplaceAll(strings.TrimPrefix(strings.Join(strings.Fields(string(shipped)), " "), "designated => "), "$APPLE_TEAM_ID", "ABCDE12345")
	assert.Equal(t, want, req, "the requirement is the one the release signs with")

	env := strings.Join(macElevationEnv("/Applications/Keylatch.app/Contents/MacOS/keylatch", "abc", req), "\n")
	assert.Contains(t, env, macReqVar+"="+req)
}

func TestElevateOnMac_NeedsTheDigestOfTheCheckedFile(t *testing.T) {
	err := elevateOnMac(context.Background(), "/x/keylatch", "")
	require.Error(t, err)
}

func TestClassifyACE(t *testing.T) {
	assert.Equal(t, aceCheckSID, classifyACE(aceAccessAllowed, 0, 0x2))
	assert.Equal(t, aceIgnore, classifyACE(aceAccessAllowed, 0, 0x1), "read-only rights change nothing")
	assert.Equal(t, aceIgnore, classifyACE(aceAccessAllowed, inheritOnlyFlag, 0x2), "inherit-only does not touch the object")
	assert.Equal(t, aceIgnore, classifyACE(aceAccessDenied, 0, 0x2))
	for _, kind := range []byte{0x4, 0x5, 0x9, 0xB, 0x7F} {
		assert.Equal(t, aceUnknown, classifyACE(kind, 0, 0x2), "allow-type entries the check cannot read fail closed: %#x", kind)
	}
}

func TestTry_OneRequestAtATime(t *testing.T) {
	s := fakeMachine(t, nil)
	s.CLIPath = func() (string, error) { return "/usr/bin/keylatch", nil }
	s.decide = func(context.Context, string, string) enforce.Decision { return enforce.Decision{Allow: true} }
	started, release := make(chan struct{}), make(chan struct{})
	s.runCLI = func(context.Context, string, []string, *limitWriter) error {
		close(started)
		<-release
		return nil
	}
	done := make(chan error, 1)
	go func() { _, err := s.Try(context.Background(), "openrouter"); done <- err }()
	<-started

	_, err := s.Try(context.Background(), "openrouter")
	require.ErrorIs(t, err, onboarding.ErrTryBusy)
	close(release)
	require.NoError(t, <-done)
}
