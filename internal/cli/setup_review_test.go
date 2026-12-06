package cli

import (
	"encoding/json"
	"errors"
	"github.com/keylatch/keylatch/internal/callerkind"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/onboarding"
)

func setupExit(err error) (int, string) {
	var b strings.Builder
	code := ReportError(rootWithGatewayInit(), []string{"setup"}, err, &b)
	return code, b.String()
}

func TestSetup_ExitCodes(t *testing.T) {
	cases := []struct {
		name string
		args []string
		env  map[string]string
		llm  bool
		code int
	}{
		{name: "no vault and no --yes", args: []string{"--non-interactive"}, code: 1},
		{name: "a bad namespace", args: []string{"--non-interactive", "--vault", "1password", "--namespace", "a=b"}, code: 1},
		{name: "an unknown vault", args: []string{"--vault", "nope"}, code: 1},
		{name: "the key is not in the environment", args: []string{"--non-interactive", "--vault", "1password", "--connect", "openrouter", "--from-env"}, code: 1},
		{name: "the vault is not installed", args: []string{"--non-interactive", "--vault", "bitwarden"}, code: 5},
		{name: "the provider call fails", args: []string{"--non-interactive", "--vault", "1password", "--connect", "openrouter", "--from-env"}, env: map[string]string{"OPENROUTER_API_KEY": "placeholder-value"}, code: 5},
		{name: "an interactive run in an AI session", args: []string{}, llm: true, code: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := stubSetup(t, readyOP)
			s.selfErr = errors.New("exit status 5")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if tc.llm {
				t.Setenv("CLAUDECODE", "1")
			}
			_, _, err := cbRun(t, append([]string{"setup", "--no-daemon-start"}, tc.args...)...)
			require.Error(t, err)
			code, _ := setupExit(err)
			assert.Equal(t, tc.code, code)
		})
	}
}

func TestSetup_UnattendedFailureEndsWithTheJSONAndPrintsNothingAfterIt(t *testing.T) {
	stubSetup(t, readyOP)
	stdout, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--vault", "1password", "--connect", "openrouter")
	require.Error(t, err)
	assert.Empty(t, stdout, "an unattended run leaves stdout empty")
	var res setupResult
	require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res), stderr)
	assert.False(t, res.OK)
	require.NotNil(t, res.Error)
	assert.Equal(t, "input_required", res.Error.Code)
	assert.Equal(t, "1password", res.Vault)
	code, printed := setupExit(err)
	assert.Equal(t, 1, code)
	assert.Empty(t, printed, "the JSON is the last thing the run prints")
}

func TestSetup_UnattendedSuccessLeavesStdoutEmpty(t *testing.T) {
	s := stubSetup(t, readyOP)
	s.connected = []string{"openrouter"}
	stdout, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
	require.NoError(t, err, stderr)
	assert.Empty(t, stdout)
}

func TestSetup_JSONNamesTheVaultOfARerun(t *testing.T) {
	stubSetup(t, readyOP)
	_, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--vault", "1password")
	require.NoError(t, err, stderr)
	_, stderr, err = cbRun(t, "setup", "--non-interactive", "--broker=no")
	require.NoError(t, err, stderr)
	var res setupResult
	require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
	assert.Equal(t, "1password", res.Vault, "the vault comes from the configuration when the step was already done")
}

func TestSetup_VaultFlagAgainstAnotherConfiguredVault(t *testing.T) {
	run := func(t *testing.T, llm bool, extra ...string) (string, error) {
		stubSetup(t, vaultState{BWFound: true, BWReady: true, OPFound: true, OPReady: true})
		configuredAs(t, "op")
		if llm {
			t.Setenv("CLAUDECODE", "1")
		}
		_, stderr, err := cbRun(t, append([]string{"setup", "--non-interactive", "--broker=no", "--no-daemon-start", "--vault", "bitwarden"}, extra...)...)
		return stderr, err
	}
	t.Run("without --force the step runs and refuses", func(t *testing.T) {
		stderr, err := run(t, false)
		var n *onboarding.NextStepError
		require.ErrorAs(t, err, &n, stderr)
		assert.Equal(t, "vault_change_needs_force", n.Code)
		assert.Contains(t, err.Error(), "from 1password to bitwarden")
		code, _ := setupExit(err)
		assert.Equal(t, 1, code)
		assert.Equal(t, "op", cbLoadConfig(t, os.Getenv("KEYLATCH_CONFIG_DIR")).Backend, "nothing changed")
	})
	t.Run("--force changes it and says what changed", func(t *testing.T) {
		stderr, err := run(t, false, "--force")
		require.NoError(t, err, stderr)
		assert.Contains(t, stderr, "from 1password to bitwarden")
		assert.Equal(t, "bw", cbLoadConfig(t, os.Getenv("KEYLATCH_CONFIG_DIR")).Backend)
	})
	t.Run("an AI session never changes it, even with --force", func(t *testing.T) {
		stderr, err := run(t, true, "--force")
		var n *onboarding.NextStepError
		require.ErrorAs(t, err, &n, stderr)
		assert.Equal(t, "vault_change_blocked", n.Code)
		code, _ := setupExit(err)
		assert.Equal(t, 2, code)
		assert.Equal(t, "op", cbLoadConfig(t, os.Getenv("KEYLATCH_CONFIG_DIR")).Backend)
	})
	t.Run("the same vault is a no-op", func(t *testing.T) {
		stubSetup(t, readyOP)
		configuredAs(t, "op")
		t.Setenv("CLAUDECODE", "1")
		_, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--no-daemon-start", "--vault", "1password")
		require.NoError(t, err, stderr)
	})
}

func TestSetup_ANewBitwardenServerIsAChange(t *testing.T) {
	stubSetup(t, readyBW)
	dir := os.Getenv("KEYLATCH_CONFIG_DIR")
	_, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--no-daemon-start", "--vault", "bitwarden", "--server", "https://one.example.test")
	require.NoError(t, err, stderr)
	_, stderr, err = cbRun(t, "setup", "--non-interactive", "--broker=no", "--no-daemon-start", "--vault", "bitwarden", "--server", "https://two.example.test")
	var n *onboarding.NextStepError
	require.ErrorAs(t, err, &n, stderr)
	assert.Equal(t, "vault_change_needs_force", n.Code)
	assert.Equal(t, "https://one.example.test", cbLoadConfig(t, dir).BW.Server)
}

func TestSetup_ProbesAreCheapAndNarrow(t *testing.T) {
	s := stubSetup(t, readyOP)
	s.connected = []string{"openrouter"}
	_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
	require.NoError(t, err, stderr)
	for _, only := range s.detects {
		assert.Equal(t, "1password", only, "only the vault in use is probed")
	}
	assert.LessOrEqual(t, len(s.detects), 3)
	assert.LessOrEqual(t, s.connCalls, 4, "connections are listed once per question, not once per step")
}

func TestSetup_NoVaultFlagProbesOnlyTheKeychainWhenUnattended(t *testing.T) {
	s := stubSetup(t, readyBW)
	_, stderr, err := cbRun(t, "setup", "--yes", "--broker=no", "--no-daemon-start")
	require.NoError(t, err, stderr)
	for _, only := range s.detects {
		assert.Equal(t, "keychain", only)
	}
	var res setupResult
	require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
	assert.Equal(t, "keychain", res.Vault)
}

func TestAgentsDone(t *testing.T) {
	cases := []struct {
		name             string
		named, installed []string
		want             bool
	}{
		{name: "none named, one installed", installed: []string{"claude-code"}, want: true},
		{name: "none named, none installed"},
		{name: "the named one is installed", named: []string{"claude-code"}, installed: []string{"claude-code"}, want: true},
		{name: "another is installed", named: []string{"codex"}, installed: []string{"claude-code"}},
		{name: "one of two is installed", named: []string{"claude-code", "codex"}, installed: []string{"claude-code"}},
		{name: "an unknown name is never done", named: []string{"no-such-harness"}, installed: []string{"claude-code"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, agentsDone(tc.named, tc.installed))
		})
	}
}

func TestSetupAgents_NamedAgentRunsWhenAnotherIsInstalled(t *testing.T) {
	s := stubSetup(t, readyOP)
	s.rows = []agentRow{{ID: "claude-code", Name: "Claude Code", Support: "guard", Detected: true, Hook: stateInstalled}}
	_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--agents", "no-such-harness", "--broker=no", "--non-interactive")
	var n *onboarding.NextStepError
	require.ErrorAs(t, err, &n, stderr)
	assert.Equal(t, "no_agents", n.Code, "the step is not skipped as done because another agent is installed")
}

func TestSetupConnect_SecretFromStandardInput(t *testing.T) {
	t.Run("name=@- reads the value from stdin", func(t *testing.T) {
		s := stubSetup(t, readyOP)
		_, stderr, err := cbRunIn(t, "the-key-text", "setup", "--non-interactive", "--broker=no", "--vault", "1password", "--connect", "openrouter", "--stdin-field", "api_key=@-")
		require.NoError(t, err, stderr)
		require.Len(t, s.calls, 1)
		assert.Equal(t, []string{"connection", "add", "openrouter", "--non-interactive", "-f", "api_key=@-"}, s.calls[0].args)
		assert.Equal(t, "the-key-text", s.calls[0].stdin)
		assert.NotContains(t, stderr, "visible to other processes")
	})
	t.Run("a value written on the command line is refused before anything runs", func(t *testing.T) {
		s := stubSetup(t, readyOP)
		_, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--vault", "1password", "--connect", "openrouter", "--stdin-field", "api_key=placeholder-value")
		var n *onboarding.NextStepError
		require.ErrorAs(t, err, &n, stderr)
		assert.Equal(t, "setup_flag", n.Code)
		assert.Empty(t, s.calls, "no step runs, so the key is never stored or sent")
		assert.Contains(t, err.Error(), "--stdin-field <name>=@-")
		for _, out := range []string{err.Error(), stderr} {
			assert.NotContains(t, out, "placeholder-value")
			assert.NotContains(t, out, "api_key=")
		}
	})
}

func TestSetupConnect_YesWithoutConnectSkipsTheStep(t *testing.T) {
	stubSetup(t, readyOP)
	_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
	require.NoError(t, err, stderr)
	var res setupResult
	require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
	assert.Equal(t, onboarding.StatusSkipped, res.Steps[1].Status)
}

func TestSetupConnect_ARunNamingAnotherProviderStillRunsTheStep(t *testing.T) {
	s := stubSetup(t, readyOP)
	s.connected = []string{"anthropic"}
	t.Setenv("OPENROUTER_API_KEY", "placeholder-value")
	_, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--vault", "1password", "--connect", "openrouter", "--from-env")
	require.NoError(t, err, stderr)
	require.Len(t, s.calls, 1)
}

func TestSetupConnect_ReferencePromptRejectsOtherSchemesWithoutEchoing(t *testing.T) {
	s := stubSetup(t, readyOP)
	cbScriptStdin(t, "1\nopenrouter\n1\ny\nhttp://not-a-vault.example/secret-text\nop://Private/openrouter/api_key\nn\n")
	stdout, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
	require.NoError(t, err, stderr)
	assert.Contains(t, stdout, onboarding.ReferenceFormat)
	assert.NotContains(t, stdout+stderr, "secret-text")
	require.NotEmpty(t, s.calls)
	assert.Equal(t, []string{"connection", "add", "openrouter", "--provider-ref", "api_key=op://Private/openrouter/api_key"}, s.calls[0].args)
}

func TestValidReference(t *testing.T) {
	for ref, want := range map[string]bool{
		"op://Private/item/field": true, "aws-sm://eu-west-1/name": true, "hashivault://secret/path#f": true, "bw://org/col/item/f": true,
		"op://": false, "https://example.test/x": false, "file:///etc/passwd": false, "plain-key-text": false, "": false,
	} {
		assert.Equal(t, want, validReference(ref), ref)
	}
}

func TestShownNeverEchoesALongOrSpacedValue(t *testing.T) {
	assert.Equal(t, `"openai"`, shown("openai"))
	assert.Equal(t, "(not shown)", shown(strings.Repeat("k", 41)))
	assert.Equal(t, "(not shown)", shown("two words"))
}

func TestSetupTry_DefaultPolicy(t *testing.T) {
	start := func(t *testing.T) *setupStubs {
		s := stubSetup(t, readyOP)
		s.connected, s.hostAllowed = []string{"openrouter"}, false
		configuredAs(t, "op")
		return s
	}
	allowLine := "keylatch policy allow openrouter --as host --runtime " + hostRuntimeFor("openrouter")

	t.Run("yes allows it and sends the request", func(t *testing.T) {
		s := start(t)
		cbScriptStdin(t, "y\ny\n")
		stdout, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Equal(t, 1, s.allowCalls)
		assert.Contains(t, stdout, allowLine)
		assert.Contains(t, stdout, "Allow commands you run yourself to use openrouter?")
		require.Len(t, s.calls, 1)
		assert.Equal(t, "run", s.calls[0].args[0])
	})
	t.Run("No is the default and sends nothing", func(t *testing.T) {
		s := start(t)
		cbScriptStdin(t, "y\n\n")
		stdout, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Zero(t, s.allowCalls)
		assert.Empty(t, s.calls)
		assert.Contains(t, stdout, allowLine, "the command is printed for later")
		assert.Contains(t, stdout, onboarding.TryAllowDeclined)
	})
	t.Run("a refused presence check skips the request", func(t *testing.T) {
		s := start(t)
		s.allowErr = errors.New("policy.change was not approved")
		cbScriptStdin(t, "y\ny\n")
		stdout, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Equal(t, 1, s.allowCalls)
		assert.Empty(t, s.calls)
		assert.Contains(t, stdout, onboarding.TryAllowDeclined)
	})
	t.Run("declining the request never offers the allow command", func(t *testing.T) {
		s := start(t)
		cbScriptStdin(t, "n\n")
		_, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Zero(t, s.allowCalls)
	})
	t.Run("an approval the request also waits for is named, and nothing is sent", func(t *testing.T) {
		s := start(t)
		s.approval = true
		cbScriptStdin(t, "y\ny\n")
		stdout, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Contains(t, stdout, onboarding.TryApprovalWaits)
		assert.Empty(t, s.calls)
	})
	t.Run("--yes never grants and puts the command in the result before the try command", func(t *testing.T) {
		s := start(t)
		_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Zero(t, s.allowCalls)
		assert.Empty(t, s.calls)
		var res setupResult
		require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
		assert.Equal(t, allowLine, res.Allow)
		assert.Contains(t, res.Try, "keylatch run openrouter --")
		assert.Less(t, strings.Index(stderr, allowLine), strings.Index(stderr, "keylatch run openrouter --"))
		assert.Contains(t, stderr, onboarding.TryAllowNeedsTerminal)
	})
	t.Run("a service runner is asked for as a service, not as a host", func(t *testing.T) {
		s := start(t)
		old := setupTryCaller
		setupTryCaller = func() callerkind.Kind { return callerkind.Service }
		t.Cleanup(func() { setupTryCaller = old })
		_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Zero(t, s.allowCalls)
		var res setupResult
		require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
		assert.Equal(t, "keylatch policy allow openrouter --as service --runtime "+hostRuntimeFor("openrouter"), res.Allow)
		assert.Contains(t, stderr, onboarding.TryServiceDenied)
		assert.Contains(t, res.Try, "keylatch run openrouter --")
	})
	t.Run("a connection the policy already allows has no allow command", func(t *testing.T) {
		s := start(t)
		s.hostAllowed = true
		_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		var res setupResult
		require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
		assert.Empty(t, res.Allow)
	})
}

func TestSetupTry_PicksTheConnectionNeverTheFirstOne(t *testing.T) {
	t.Run("a --connect value wins", func(t *testing.T) {
		s := stubSetup(t, readyOP)
		s.connected = []string{"anthropic", "openrouter"}
		_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--connect", "openrouter", "--yes", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Contains(t, stderr, "keylatch run openrouter --")
	})
	t.Run("several connections and no choice: an unattended run tries none", func(t *testing.T) {
		s := stubSetup(t, readyOP)
		s.connected = []string{"anthropic", "openrouter"}
		_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.NotContains(t, stderr, "keylatch run anthropic")
		assert.Contains(t, stderr, onboarding.TryWhichUnattended)
	})
	t.Run("a person is asked", func(t *testing.T) {
		s := stubSetup(t, readyOP)
		s.connected = []string{"anthropic", "openrouter"}
		configuredAs(t, "op")
		cbScriptStdin(t, "openrouter\nn\n")
		stdout, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
		require.NoError(t, err, stderr)
		assert.Contains(t, stdout, onboarding.TryWhich)
		assert.Contains(t, stdout, "keylatch run openrouter --")
	})
}

func TestLauncherUnsafe(t *testing.T) {
	assert.Contains(t, launcherUnsafe(filepath.Join(os.TempDir(), "keylatch")), "temporary directory")
	if runtime.GOOS == "windows" {
		return
	}
	dir, err := os.MkdirTemp(".", "writable-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	abs, err := filepath.Abs(dir)
	require.NoError(t, err)
	if strings.HasPrefix(abs, os.TempDir()) {
		t.Skip("the working directory is itself under the temporary directory")
	}
	file := filepath.Join(abs, "harness")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o755)) //nolint:gosec // a test executable
	require.NoError(t, os.Chmod(abs, 0o700))                   //nolint:gosec // a test directory
	assert.Empty(t, launcherUnsafe(file))
	require.NoError(t, os.Chmod(file, 0o775)) //nolint:gosec // the point of the test
	assert.Contains(t, launcherUnsafe(file), "can be changed by other users")
	require.NoError(t, os.Chmod(file, 0o755)) //nolint:gosec // a test executable
	require.NoError(t, os.Chmod(abs, 0o777))  //nolint:gosec // the point of the test
	assert.Contains(t, launcherUnsafe(file), "can be changed by other users")
}

func TestWriteProfileAtomic(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes and symlinks differ on Windows")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, ".bashrc")
	require.NoError(t, os.WriteFile(file, []byte("old\n"), 0o644)) //nolint:gosec // a profile is world-readable
	require.NoError(t, writeProfileAtomic(file, []byte("new\n")))
	got, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.Equal(t, "new\n", string(got))
	info, err := os.Stat(file)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(), "the mode the file had is kept")

	target := filepath.Join(dir, "managed")
	require.NoError(t, os.WriteFile(target, []byte("managed\n"), 0o600))
	link := filepath.Join(dir, ".zshrc")
	require.NoError(t, os.Symlink(target, link))
	require.Error(t, writeProfileAtomic(link, []byte("new\n")), "a symlink is not followed")
	got, _ = os.ReadFile(target)
	assert.Equal(t, "managed\n", string(got))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.False(t, strings.HasPrefix(e.Name(), ".keylatch-profile-"), "no temporary file is left behind")
	}
}

func TestSetupHelpDocumentsTheSecretRouteAndTheResult(t *testing.T) {
	c := newSetupCmd()
	var b strings.Builder
	c.SetOut(&b)
	require.NoError(t, c.Help())
	help := b.String()
	for _, want := range []string{"--stdin-field <name>=@-", "OPENAI_API_KEY", "passwordless sudo", "last line of stderr", `"allow"`, "OS keychain"} {
		assert.Contains(t, help, want)
	}
	assert.NotContains(t, help, "KEYLATCH_<FIELD_NAME>")
}

func TestSetupCheck_AGatewayThatDoesNotStartIsNotReportedAsFine(t *testing.T) {
	stubSetup(t, readyOP)
	cbFakeSelf(t, "fail-gateway-up")
	_, stderr, err := cbRun(t, "setup", "--vault", "1password", "--yes", "--broker=no")
	var n *onboarding.NextStepError
	require.ErrorAs(t, err, &n, stderr)
	assert.Equal(t, "gateway_not_running", n.Code)
	assert.NotContains(t, stderr, "Everything checks out")
	var res setupResult
	require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
	require.NotNil(t, res.Doctor, "the check ran")
	assert.False(t, res.OK)
}

func TestSetupVault_OperatorChosenFileBackendNeedsNoAnswer(t *testing.T) {
	stubSetup(t, vaultState{KeychainErr: errors.New("no keyring")})
	configuredAs(t, "file")
	out := observeVault(&cobra.Command{}, "")
	assert.Equal(t, onboarding.StatusDone, out.Status)
}

func TestResolveExistingPath_ResolvesTheFolderOfAFileNotCreatedYet(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	want, err := filepath.EvalSymlinks(real)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(want, "a", "keylatch"), resolveExistingPath(filepath.Join(link, "a", "keylatch")))
}
