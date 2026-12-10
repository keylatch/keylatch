package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/doctor"
	"github.com/keylatch/keylatch/internal/onboarding"
)

func TestSetupBroker_Step(t *testing.T) {
	noSystemd := errors.New("the system broker needs systemd, and systemd is not running here.")
	cases := []struct {
		name     string
		args     []string
		platform error
		code     string
		want     string
	}{
		{name: "--broker=no skips", args: []string{"--broker=no", "--non-interactive"}, want: "System broker skipped"},
		{name: "--yes alone prints the command for later", args: []string{"--yes"}, want: "sudo keylatch setup broker"},
		{name: "no systemd explains and completes", args: []string{"--broker=auto", "--non-interactive"}, platform: noSystemd, want: "Setup is complete in in-user mode."},
		{name: "--broker=yes without systemd fails", args: []string{"--broker=yes", "--non-interactive"}, platform: noSystemd, code: "broker_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubSetup(t, readyOP)
			setupBrokerHost.platform = func() error { return tc.platform }
			setupBrokerHost.goos = "linux"
			setupBrokerHost.sudo = func() string { return "/usr/bin/sudo" }
			setupBrokerHost.llmSession = func() bool { return false }
			setupBrokerHost.terminal = func() bool { return false }
			setupBrokerHost.elevated = func() bool { return false }
			args := append([]string{"setup", "--vault", "1password", "--no-daemon-start"}, tc.args...)
			_, stderr, err := cbRun(t, args...)
			if tc.code != "" {
				var n *onboarding.NextStepError
				require.ErrorAs(t, err, &n, stderr)
				assert.Equal(t, tc.code, n.Code)
				nextOf(t, err)
				assert.Contains(t, err.Error(), "needs systemd")
				return
			}
			assert.Contains(t, stderr, tc.want)
		})
	}
}

func TestSetupAgents_NonInteractive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake harness is a shell script")
	}
	t.Run("--agents installs the guard and prints the command for the launcher, writing none", func(t *testing.T) {
		stubSetup(t, readyOP)
		fakeHarness(t, "claude")
		home := os.Getenv("HOME")
		_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--agents", "claude-code", "--broker=no", "--no-daemon-start", "--non-interactive")
		require.NoError(t, err, stderr)
		settings, rerr := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
		require.NoError(t, rerr)
		assert.Contains(t, string(settings), "guard")
		_, rerr = os.Stat(filepath.Join(home, ".local", "bin", "claude"))
		assert.True(t, os.IsNotExist(rerr), "an unattended run writes no wrapper")
		_, rerr = os.Stat(filepath.Join(home, ".bashrc"))
		assert.True(t, os.IsNotExist(rerr), "an unattended run writes no alias")
		assert.Contains(t, stderr, "keylatch setup agent claude-code")
		var res setupResult
		require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
		assert.Equal(t, onboarding.StatusDone, res.Steps[3].Status)
	})
	t.Run("an unknown harness names the command to run", func(t *testing.T) {
		stubSetup(t, readyOP)
		_, _, err := cbRun(t, "setup", "--vault", "1password", "--agents", "no-such-harness", "--broker=no", "--non-interactive")
		var n *onboarding.NextStepError
		require.ErrorAs(t, err, &n)
		assert.Equal(t, "no_agents", n.Code)
		nextOf(t, err)
	})
	t.Run("--yes with no harness found skips the step", func(t *testing.T) {
		stubSetup(t, readyOP)
		_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Contains(t, stderr, "No agent was found")
	})
	t.Run("--yes sets up every harness found", func(t *testing.T) {
		s := stubSetup(t, readyOP)
		s.rows = []agentRow{{ID: "claude-code", Name: "Claude Code", Support: "guard", Detected: true, Hook: stateMissing}}
		fakeHarness(t, "claude")
		home := os.Getenv("HOME")
		_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.FileExists(t, filepath.Join(home, ".claude", "settings.json"))
	})
}

func TestSetupAgents_InteractiveShowsTheDiffBeforeWriting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake harness is a shell script")
	}
	cases := []struct {
		name    string
		answers string
		written bool
		code    string
	}{
		{name: "confirmed", answers: "\ny\nn\n\n", written: true},
		{name: "declined", answers: "\nn\nn\n"},
		{name: "none", answers: "none\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := stubSetup(t, readyOP)
			s.connected = []string{"openrouter"}
			s.rows = []agentRow{{ID: "claude-code", Name: "Claude Code", Support: "guard", Detected: true, Hook: stateMissing}}
			fakeHarness(t, "claude")
			configuredAs(t, "op")
			cbScriptStdin(t, tc.answers)
			stdout, _, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
			if tc.code != "" {
				var n *onboarding.NextStepError
				require.ErrorAs(t, err, &n)
				assert.Equal(t, tc.code, n.Code)
			}
			if tc.name == "declined" {
				require.NoError(t, err, "declining one agent skips it and setup goes on")
				assert.Contains(t, stdout, "Skipped Claude Code")
				assert.Contains(t, stdout, "nothing has been tested yet")
				assert.NotContains(t, stdout, "You're set up!")
			}
			if tc.name != "none" {
				assert.Contains(t, stdout, "+++", "the diff is shown")
				assert.Contains(t, stdout, "Make this change?")
			}
			_, statErr := os.Stat(filepath.Join(os.Getenv("HOME"), ".claude", "settings.json"))
			assert.Equal(t, tc.written, statErr == nil)
		})
	}
}

func TestSetupCheck_ShowsOnlyFailuresWithTheirFix(t *testing.T) {
	s := stubSetup(t, readyOP)
	s.failures = []doctor.Status{{Name: "gateway.up", Detail: "not running", Fix: "keylatch gateway up"}}
	_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
	var n *onboarding.NextStepError
	require.ErrorAs(t, err, &n, stderr)
	assert.Equal(t, "check_failed", n.Code)
	nextOf(t, err)
	assert.Contains(t, stderr, "gateway.up: not running")
	assert.Contains(t, stderr, "fix: keylatch gateway up")
	assert.NotContains(t, stderr, "fine")
	var res setupResult
	require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
	assert.False(t, res.OK)
	assert.Equal(t, 1, res.Doctor.Fail)
	require.NotNil(t, res.Error)
	assert.Equal(t, "check_failed", res.Error.Code)
}

func TestSetupCheck_GatewayStartsUnlessSkipped(t *testing.T) {
	stubSetup(t, readyOP)
	log := cbFakeSelf(t, "ok")
	_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no")
	require.NoError(t, err, stderr)
	assert.Contains(t, cbReadLog(t, log), "gateway up --detach")
}

func TestSetupTry(t *testing.T) {
	t.Run("--yes prints the command and does not run it", func(t *testing.T) {
		s := stubSetup(t, readyOP)
		s.connected = []string{"openrouter"}
		_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Contains(t, stderr, "keylatch run openrouter -- curl -sS --fail --max-time 30 https://openrouter.ai/api/v1/models")
		assert.Empty(t, s.calls)
		var res setupResult
		require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
		assert.Contains(t, res.Try, "keylatch run openrouter -- curl")
	})
	cases := []struct {
		name   string
		answer string
		ran    bool
		code   string
		fail   error
	}{
		{name: "Enter runs it", answer: "\n", ran: true},
		{name: "no skips it", answer: "n\n"},
		{name: "a failed request names the next command", answer: "y\n", ran: true, code: "try_failed", fail: errors.New("exit status 22")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := stubSetup(t, readyOP)
			s.connected, s.selfErr = []string{"openrouter"}, tc.fail
			configuredAs(t, "op")
			cbScriptStdin(t, tc.answer)
			stdout, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
			if tc.code != "" {
				var n *onboarding.NextStepError
				require.ErrorAs(t, err, &n, stderr)
				assert.Equal(t, tc.code, n.Code)
				nextOf(t, err)
			} else {
				require.NoError(t, err, stderr)
			}
			assert.Equal(t, tc.ran, len(s.calls) == 1, stdout)
			if tc.ran {
				assert.Equal(t, "run", s.calls[0].args[0])
			}
		})
	}
	t.Run("no connection means nothing to try", func(t *testing.T) {
		stubSetup(t, readyOP)
		_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Contains(t, stderr, "No connection to try yet")
	})
}

func TestTryCommand(t *testing.T) {
	cbIsolate(t)
	argv, ok := tryCommand("openrouter")
	assert.True(t, ok)
	assert.Equal(t, []string{"run", "openrouter", "--", "curl", "-sS", "--fail", "--max-time", "30", "https://openrouter.ai/api/v1/models"}, argv)
	argv, ok = tryCommand("gcp")
	assert.False(t, ok, "a placeholder provider has no generic request")
	assert.Equal(t, []string{"run", "gcp", "--", "<provider command>"}, argv)
}

func TestSetup_RetiredFlagsAreUnknown(t *testing.T) {
	for _, flag := range []string{"--headless", "--backend=file"} {
		stubSetup(t, readyOP)
		_, _, err := cbRun(t, "setup", flag)
		require.Error(t, err, flag)
		assert.Contains(t, err.Error(), "unknown flag")
	}
}

func TestSetup_EveryErrorNamesTheNextCommand(t *testing.T) {
	cases := [][]string{
		{"--vault", "nope"},
		{"--non-interactive"},
		{"--non-interactive", "--vault", "bitwarden"},
		{"--non-interactive", "--vault", "keychain"},
		{"--non-interactive", "--vault", "1password", "--connect", "nope", "--from-env"},
		{"--non-interactive", "--vault", "1password", "--connect", "openrouter"},
		{"--non-interactive", "--vault", "1password", "--agents", "nope"},
		{"--non-interactive", "--vault", "1password", "--broker=yes"},
		{"--non-interactive", "--vault", "1password", "--stdin-field", "bad"},
		{"--non-interactive", "--vault", "1password", "--namespace", "a=b"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			stubSetup(t, vaultState{OPFound: true, OPReady: true, KeychainErr: errors.New("no keyring")})
			setupBrokerHost.platform = func() error {
				return errors.New("the system broker needs systemd, and systemd is not running here.")
			}
			_, _, err := cbRun(t, append([]string{"setup", "--no-daemon-start"}, args...)...)
			require.Error(t, err)
			nextOf(t, err)
		})
	}
}

func TestSetup_RefusesAnAISession(t *testing.T) {
	stubSetup(t, readyOP)
	t.Setenv("CLAUDECODE", "1")
	_, _, err := cbRun(t, "setup")
	var n *onboarding.NextStepError
	require.ErrorAs(t, err, &n)
	assert.Equal(t, "agent_session", n.Code)
	assert.Contains(t, err.Error(), "CLAUDECODE")
	nextOf(t, err)
	assert.NotContains(t, err.Error(), "--headless")
}

func TestSetup_UnattendedRunsAreAllowedInAnAISession(t *testing.T) {
	stubSetup(t, readyOP)
	t.Setenv("CLAUDECODE", "1")
	_, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--vault", "1password")
	require.NoError(t, err, stderr)
}

func TestSetup_YesRunsEveryStepAndReportsThem(t *testing.T) {
	s := stubSetup(t, readyOP)
	s.connected = []string{"openrouter"}
	_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
	require.NoError(t, err, stderr)
	var res setupResult
	require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
	require.True(t, res.OK)
	require.Len(t, res.Steps, 6)
	for i, id := range onboarding.Steps() {
		assert.Equal(t, id, res.Steps[i].ID)
	}
	assert.Equal(t, onboarding.StatusDone, res.Steps[0].Status)
	assert.Equal(t, onboarding.StatusDone, res.Steps[1].Status)
	assert.Equal(t, onboarding.StatusDone, res.Steps[4].Status)
}

func TestSetupBroker_InteractiveExplainsWhatAdoptDoes(t *testing.T) {
	stubSetup(t, readyOP)
	setupBrokerHost.platform = func() error { return nil }
	setupBrokerHost.goos = "linux"
	setupBrokerHost.llmSession = func() bool { return false }
	setupBrokerHost.terminal = func() bool { return true }
	setupBrokerHost.elevated = func() bool { return false }
	setupBrokerHost.sudo = func() string { return "" }
	cbScriptStdin(t, "2\n\n")
	stdout, stderr, err := cbRun(t, "setup", "--no-daemon-start")
	require.NoError(t, err, stderr)
	assert.Contains(t, stdout, onboarding.BrokerAdoptHint)
	assert.Contains(t, stdout, "sudo keylatch setup broker")
}
