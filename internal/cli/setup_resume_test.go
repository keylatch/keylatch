package cli

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/testutil"
	"github.com/stretchr/testify/require"
)

func TestSetupInteractive_ExistingConfigContinuesWizard(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("KEYLATCH_CONFIG_DIR", configDir)
	testutil.ClearLLMSessionEnv(t)

	require.NoError(t, config.Save(filepath.Join(configDir, "config.json"), config.Config{
		Version:          1,
		Backend:          "keychain",
		DefaultNamespace: "default",
	}))

	oldScannerFn := stdinScannerFn
	t.Cleanup(func() {
		stdinScannerFn = oldScannerFn
		scannerOnce = &sync.Once{}
		sharedScanner = nil
	})
	scannerOnce = &sync.Once{}
	sharedScanner = nil
	stdinScannerFn = func() *bufio.Scanner {
		return bufio.NewScanner(strings.NewReader("\n\n\n\n"))
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	root := NewRootCommand()
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"setup", "--backend", "file", "--no-daemon-start"})

	require.NoError(t, root.Execute())
	require.Contains(t, stdout.String(), "Existing Keylatch config found")
	require.Contains(t, stdout.String(), "[1/5] Detecting platform")
	require.Contains(t, stdout.String(), "[4/5] Connect your first provider")
	require.NotContains(t, stdout.String(), "You're already set up")

	cfg, err := config.Load(filepath.Join(configDir, "config.json"))
	require.NoError(t, err)
	require.Equal(t, "file", cfg.Backend)
}

// setupResumeStdin builds a stdinScannerFn replacement feeding the given
// lines (in order) as terminal-style responses, and installs it for the
// duration of the test (resume scenarios below).
func setupResumeStdin(t *testing.T, lines ...string) {
	t.Helper()
	oldScannerFn := stdinScannerFn
	t.Cleanup(func() {
		stdinScannerFn = oldScannerFn
		scannerOnce = &sync.Once{}
		sharedScanner = nil
	})
	scannerOnce = &sync.Once{}
	sharedScanner = nil
	stdinScannerFn = func() *bufio.Scanner {
		return bufio.NewScanner(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	}
}

func setupResumeClearLLMEnv(t *testing.T) {
	t.Helper()
	testutil.ClearLLMSessionEnv(t)
}

// TestSetupResume_EnterThrough_KeepsConfiguredBackend verifies that
// Enter-through resume (blank answer to "Keep current backend? (Y/n)")
// keeps the configured backend rather than silently switching to the OS
// recommendation.
func TestSetupResume_EnterThrough_KeepsConfiguredBackend(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("KEYLATCH_CONFIG_DIR", configDir)
	setupResumeClearLLMEnv(t)

	require.NoError(t, config.Save(filepath.Join(configDir, "config.json"), config.Config{
		Version:          1,
		Backend:          "op",
		DefaultNamespace: "default",
	}))

	// storage branch, keep-current Y/n, mode choice, provider pick, open-UI.
	setupResumeStdin(t, "", "", "", "", "")

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	root := NewRootCommand()
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"setup", "--no-daemon-start"})

	require.NoError(t, root.Execute())
	require.Contains(t, stdout.String(), "Keep current backend [op]? (Y/n)")
	require.NotContains(t, stdout.String(), "WARNING: switching backend")

	cfg, err := config.Load(filepath.Join(configDir, "config.json"))
	require.NoError(t, err)
	require.Equal(t, "op", cfg.Backend)
}

// TestSetupResume_Switch_RequiresConfirmation verifies that actively
// choosing a different backend on resume requires a typed "switch"
// confirmation before it is persisted.
func TestSetupResume_Switch_RequiresConfirmation(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("KEYLATCH_CONFIG_DIR", configDir)
	setupResumeClearLLMEnv(t)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token") // skips the live op signin probe

	require.NoError(t, config.Save(filepath.Join(configDir, "config.json"), config.Config{
		Version:          1,
		Backend:          "bw",
		DefaultNamespace: "default",
	}))

	// storage branch, decline keep-current, pick "1" (op) from the basic
	// menu, confirm "switch", mode choice, provider pick, open-UI.
	setupResumeStdin(t, "", "n", "1", "switch", "", "", "")

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	root := NewRootCommand()
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"setup", "--no-daemon-start"})

	require.NoError(t, root.Execute())
	require.Contains(t, stdout.String(), `WARNING: switching backend from "bw" to "op"`)
	require.Contains(t, stdout.String(), "Type \"switch\" to confirm")

	cfg, err := config.Load(filepath.Join(configDir, "config.json"))
	require.NoError(t, err)
	require.Equal(t, "op", cfg.Backend)
}

// TestSetupResume_DeclineSwitch_KeepsOldBackend verifies that declining the
// typed "switch" confirmation keeps the previously configured backend.
func TestSetupResume_DeclineSwitch_KeepsOldBackend(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("KEYLATCH_CONFIG_DIR", configDir)
	setupResumeClearLLMEnv(t)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token") // skips the live op signin probe

	require.NoError(t, config.Save(filepath.Join(configDir, "config.json"), config.Config{
		Version:          1,
		Backend:          "bw",
		DefaultNamespace: "default",
	}))

	// storage branch, decline keep-current, pick "1" (op), decline the
	// switch confirmation, mode choice, provider pick, open-UI.
	setupResumeStdin(t, "", "n", "1", "", "", "", "")

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	root := NewRootCommand()
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"setup", "--no-daemon-start"})

	require.NoError(t, root.Execute())
	require.Contains(t, stdout.String(), `WARNING: switching backend from "bw" to "op"`)
	require.Contains(t, stdout.String(), `Keeping current backend "bw"`)

	cfg, err := config.Load(filepath.Join(configDir, "config.json"))
	require.NoError(t, err)
	require.Equal(t, "bw", cfg.Backend)
}

// TestSetupResume_UnreadableConfig_AbortsSetup verifies the review-flagged
// Gap is fixed: a config file that exists but cannot be read
// (permission denied) must abort setup with a clear error instead of
// silently treating it as "no configured backend" and skipping straight to
// the fresh-install flow (which would bypass the switch-confirmation gate
// entirely).
func TestSetupResume_UnreadableConfig_AbortsSetup(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("KEYLATCH_CONFIG_DIR", configDir)
	setupResumeClearLLMEnv(t)

	cfgPath := filepath.Join(configDir, "config.json")
	original := config.Config{Version: 1, Backend: "op", DefaultNamespace: "default"}
	require.NoError(t, config.Save(cfgPath, original))

	if err := os.Chmod(cfgPath, 0o000); err != nil {
		t.Skipf("cannot chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfgPath, 0o600) })
	if _, readErr := os.ReadFile(cfgPath); readErr == nil {
		t.Skip("file is still readable despite chmod 0o000 (likely running as root)")
	}

	// Only the storage-branch prompt should be consumed before setup aborts.
	setupResumeStdin(t, "")

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	root := NewRootCommand()
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"setup", "--no-daemon-start"})

	err := root.Execute()
	require.Error(t, err, "setup must abort rather than silently treat an unreadable config as fresh")
	require.Contains(t, err.Error(), cfgPath)

	require.NotContains(t, stdout.String(), "Recommended backend:", "must not fall through to the fresh-install flow")
	require.NotContains(t, stdout.String(), "Configured backend:")

	matches, globErr := filepath.Glob(cfgPath + ".bak.*")
	require.NoError(t, globErr)
	require.Empty(t, matches, "an abort must never produce a backup")

	require.NoError(t, os.Chmod(cfgPath, 0o600))
	stillOriginal, readErr := config.Load(cfgPath)
	require.NoError(t, readErr)
	require.Equal(t, original, stillOriginal, "the original config must be completely untouched")
}

// TestSetupResume_UnusableConfig_TreatedAsFreshWithWarning verifies that a
// readable-but-content-unusable config (version mismatch) surfaces the
// same unusable-config warning before the backend prompt, and is treated as
// a fresh install rather than silently skipping straight past it with no
// indication anything was wrong.
func TestSetupResume_UnusableConfig_TreatedAsFreshWithWarning(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("KEYLATCH_CONFIG_DIR", configDir)
	setupResumeClearLLMEnv(t)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token") // skips the live op signin probe
	// A fake bw on PATH makes the recommendation deterministic.
	fakeBin := t.TempDir()
	stub, content := fakeExecutable(fakeBin, "bw", "exit 0")
	require.NoError(t, os.WriteFile(stub, []byte(content), 0o755)) //nolint:gosec // a test stub must be executable
	t.Setenv("PATH", fakeBin)

	cfgPath := filepath.Join(configDir, "config.json")
	data := `{"schema_version":-1,"backend":"op","default_namespace":"work","audit":{"enabled":true,"max_size_bytes":5242880},"ui":{"bind":"127.0.0.1"}}`
	require.NoError(t, os.WriteFile(cfgPath, []byte(data), 0o600))

	// storage branch, decline the recommended backend (avoids macOS keychain
	// in CI), pick "1" (op) from the basic menu, mode choice, provider
	// pick, open-UI.
	setupResumeStdin(t, "", "n", "1", "", "", "")

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	root := NewRootCommand()
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"setup", "--no-daemon-start"})

	require.NoError(t, root.Execute())

	require.Contains(t, stderr.String(), "existing config")
	require.Contains(t, stderr.String(), "is unusable")
	require.Contains(t, stdout.String(), "Recommended backend:", "an unusable config must fall through to the fresh-install flow, not silently vanish")
	require.NotContains(t, stdout.String(), "Keep current backend", "no configured backend was recoverable, so the H2 keep-current prompt must not appear")

	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	require.Equal(t, "op", cfg.Backend)

	matches, globErr := filepath.Glob(cfgPath + ".bak.*")
	require.NoError(t, globErr)
	require.Len(t, matches, 1, "the unusable config must still be backed up once, when it is actually persisted over")
}

// TestSetupSecurityBlockMessage_NamesSignalsWithoutBypassHint verifies the
// refusal names the signals that fired and never tells the reader to unset
// them.
func TestSetupSecurityBlockMessage_NamesSignalsWithoutBypassHint(t *testing.T) {
	env := func(k string) string {
		if k == "CLAUDE_CODE" {
			return "1"
		}
		return ""
	}

	msg := setupSecurityBlockMessage(env)
	require.Contains(t, msg, "must be run interactively")
	require.Contains(t, msg, "CLAUDE_CODE")
	require.Contains(t, msg, "--headless")
	require.NotContains(t, msg, "unset")
}

func TestSetupSecurityBlockMessage_NoSignalNamed(t *testing.T) {
	msg := setupSecurityBlockMessage(func(string) string { return "" })
	require.Contains(t, msg, "must be run interactively")
	require.NotContains(t, msg, "signals:")
	require.Contains(t, msg, "--headless")
}
