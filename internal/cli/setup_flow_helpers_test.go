package cli

import (
	"context"
	"errors"
	"github.com/keylatch/keylatch/internal/callerkind"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/bootstrap"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/doctor"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/policy/enforce"
)

func cbLoadConfig(t *testing.T, cfgDir string) config.Config {
	t.Helper()
	cfg, err := config.Load(filepath.Join(cfgDir, "config.json"))
	require.NoError(t, err)
	return cfg
}

// withOSKeychain makes the OS keychain probe fail with err, or pass when err is nil.
func withOSKeychain(t *testing.T, err error) {
	t.Helper()
	old := bootstrap.ProbeOSKeychain
	t.Cleanup(func() { bootstrap.ProbeOSKeychain = old })
	bootstrap.ProbeOSKeychain = func(context.Context) error { return err }
}

func cbBareCmd() (*cobra.Command, *strings.Builder, *strings.Builder) {
	var out, errBuf strings.Builder
	c := &cobra.Command{}
	c.SetOut(&out)
	c.SetErr(&errBuf)
	return c, &out, &errBuf
}

// selfCall is one run of this program that setup asked for.
type selfCall struct {
	args  []string
	stdin string
}

// setupStubs replaces everything setup reads from the machine or starts, so a
// test sees only what setup decided.
type setupStubs struct {
	calls     []selfCall
	selfErr   error
	failures  []doctor.Status
	rows      []agentRow
	connected []string
	detects   []string // the vault each detectVaults call was for, "" for all
	connCalls int      // how often setup listed the connections

	// hostAllowed is what the policy says about a command you run yourself;
	// approval makes an allowed request wait for an approval. allowCalls counts
	// runs of the allow command, and allowErr is what it fails with.
	hostAllowed, approval bool
	allowCalls            int
	allowErr              error
}

func stubSetup(t *testing.T, vs vaultState) *setupStubs {
	t.Helper()
	cbIsolate(t)
	s := &setupStubs{hostAllowed: true}
	withOSKeychain(t, vs.KeychainErr)
	oldWSL := setupOnWSL
	setupOnWSL = func() bool { return false }
	oldDetect, oldConns, oldSelf, oldDoctor, oldRows := detectVaults, setupConnections, setupRunSelf, setupDoctor, setupAgentRows
	oldBroker, oldDecide, oldAllow, oldLauncher, oldCaller := setupBrokerHost, setupHostDecision, setupAllowHost, launcherCheck, setupTryCaller
	t.Cleanup(func() {
		setupOnWSL = oldWSL
		detectVaults, setupConnections, setupRunSelf, setupDoctor, setupAgentRows = oldDetect, oldConns, oldSelf, oldDoctor, oldRows
		setupBrokerHost, setupHostDecision, setupAllowHost, launcherCheck, setupTryCaller = oldBroker, oldDecide, oldAllow, oldLauncher, oldCaller
	})
	detectVaults = func(_ *cobra.Command, only string) vaultState { s.detects = append(s.detects, only); return vs }
	setupConnections = func(*cobra.Command) []string { s.connCalls++; return s.connected }
	setupTryCaller = func() callerkind.Kind { return callerkind.Host }
	setupHostDecision = func(context.Context, string, string, callerkind.Kind) enforce.Decision {
		return enforce.Decision{Allow: s.hostAllowed, ApprovalRequired: s.approval}
	}
	setupAllowHost = func(*cobra.Command, string, string, callerkind.Kind) error {
		s.allowCalls++
		if s.allowErr == nil {
			s.hostAllowed = true
		}
		return s.allowErr
	}
	// Test binaries and fake harnesses live in temporary directories.
	launcherCheck = func(...string) string { return "" }
	setupAgentRows = func() []agentRow { return s.rows }
	setupRunSelf = func(_ *cobra.Command, stdin io.Reader, args ...string) error {
		call := selfCall{args: args}
		if stdin != nil {
			b, _ := io.ReadAll(stdin)
			call.stdin = string(b)
		}
		s.calls = append(s.calls, call)
		return s.selfErr
	}
	setupDoctor = func(*setupRun) (doctor.Report, error) {
		return doctor.Report{OverallOK: len(s.failures) == 0, Checks: append([]doctor.Status{{Name: "fine", OK: true}}, s.failures...)}, nil
	}
	setupBrokerHost.installed = func(llmcontext.Lookup) bool { return false }
	return s
}

var (
	readyOP = vaultState{OPFound: true, OPReady: true}
	readyBW = vaultState{BWFound: true, BWReady: true}
	noVault = vaultState{KeychainErr: errors.New("no keyring in this test")}
)

func nextOf(t *testing.T, err error) string {
	t.Helper()
	next, ok := onboarding.NextOf(err)
	require.True(t, ok, "error is not an onboarding error: %v", err)
	require.NotEmpty(t, next)
	assert.Contains(t, err.Error(), "Next: "+next)
	return next
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// configuredAs writes a config that names backend, as an earlier run would.
func configuredAs(t *testing.T, backend string) {
	t.Helper()
	dir := os.Getenv("KEYLATCH_CONFIG_DIR")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	c := config.Default()
	c.Backend = backend
	require.NoError(t, config.Save(filepath.Join(dir, "config.json"), c))
}

func fakeHarness(t *testing.T, name string) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 0\n"), 0o755)) //nolint:gosec // a test executable
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}
