package onboardsys

import (
	"context"
	"errors"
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
	s.trusted = func(p string) (string, bool) { return p, true }
	s.clock = func() time.Time { return now }
	s.installed = func() bool { return false }
	release := make(chan struct{})
	entered := make(chan struct{})
	s.elevate = func(context.Context, string) error {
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
	s.elevate = func(context.Context, string) error { return errors.New("declined") }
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
