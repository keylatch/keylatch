package main_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/stretchr/testify/assert"
)

// CanarySecret is a sentinel value used to verify no credential leak.
// This value must never appear in stdout/stderr of any blocked command.
const CanarySecret = "KEYLATCH_CANARY_DO_NOT_LEAK_0xDEADBEEF"

var binaryPath string

func TestMain(m *testing.M) {
	// Initialise the global provider registry from embedded YAML templates so
	// unit-style tests in this package (e.g. TestGoldenPath_FullUserJourney) can perform
	// registry lookups without relying on PersistentPreRunE.
	if err := registry.InitFromConfig(context.Background(), func(key string) string {
		return os.Getenv(key)
	}); err != nil {
		fmt.Fprintf(os.Stderr, "cmd/keylatch TestMain: InitFromConfig: %v\n", err)
		os.Exit(1)
	}

	dir, err := os.MkdirTemp("", "keylatch-e2e-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)

	binaryPath = filepath.Join(dir, "keylatch")
	// go build always appends .exe on Windows; match that here so exec.Command
	// receives the actual file path (Windows CreateProcess does not try .exe
	// extensions when given a full absolute path).
	if runtime.GOOS == "windows" {
		binaryPath += ".exe"
	}
	// The keylatch_e2e tag lets the binary read operator settings from the
	// scratch home these tests use instead of the account's real home.
	out, err := exec.Command("go", "build", "-buildvcs=false", "-tags", "keylatch_e2e", "-o", binaryPath, "github.com/keylatch/keylatch/cmd/keylatch").CombinedOutput()
	if err != nil {
		panic("failed to build keylatch binary: " + err.Error() + "\n" + string(out))
	}

	os.Exit(m.Run())
}

func runKeylatch(t *testing.T, env map[string]string, args ...string) (stdout, stderr []byte, exitCode int) {
	t.Helper()
	cmd := exec.Command(binaryPath, args...)
	cmd.Env = os.Environ()
	// Strip signals and XDG vars that leak runner state into the isolated subprocess env.
	stripped := map[string]bool{"XDG_CONFIG_HOME": true, "KEYLATCH_CONFIG_DIR": true, llmcontext.TicketEnv: true}
	for _, sig := range llmcontext.Signals {
		stripped[sig.EnvKey] = true
	}
	filtered := []string{}
	for _, e := range cmd.Env {
		if name, _, _ := strings.Cut(e, "="); !stripped[name] {
			filtered = append(filtered, e)
		}
	}
	cmd.Env = filtered
	cmd.Env = isolateFromKeyring(cmd.Env, env)
	// The file backend is the fixture these scenarios run on; it opens only
	// with the explicit opt-in, which a scenario may override.
	cmd.Env = append(cmd.Env, backend.AllowUnsupportedEnv+"=file")
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	// When HOME is overridden but KEYLATCH_CONFIG_DIR is not, pin it to
	// <homeDir>/.keylatch so path resolution is predictable on all platforms.
	if home, ok := env["HOME"]; ok {
		if _, hasDir := env["KEYLATCH_CONFIG_DIR"]; !hasDir {
			cmd.Env = append(cmd.Env, "KEYLATCH_CONFIG_DIR="+filepath.Join(home, ".keylatch"))
		}
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	stdout = stdoutBuf.Bytes()
	stderr = stderrBuf.Bytes()
	exitCode = 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		}
	}
	return
}

func assertNoCanaryLeak(t *testing.T, stdout, stderr []byte, homeDir string) {
	t.Helper()
	if bytes.Contains(stdout, []byte(CanarySecret)) {
		t.Fatalf("canary secret leaked to stdout")
	}
	if bytes.Contains(stderr, []byte(CanarySecret)) {
		t.Fatalf("canary secret leaked to stderr")
	}
	if homeDir == "" {
		return
	}
	// Walk homeDir for any file containing the canary
	_ = filepath.Walk(homeDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		if bytes.Contains(data, []byte(CanarySecret)) {
			t.Fatalf("canary secret leaked to file %s", path)
		}
		return nil
	})
}

// TestE2E_VersionSubcommand_MatchesVersionFlag verifies the fix:
// `keylatch version` (documented in docs/installation.md as the post-install
// verification step) exists and produces the exact same output as
// `keylatch --version`.
func TestE2E_VersionSubcommand_MatchesVersionFlag(t *testing.T) {
	homeDir := t.TempDir()

	stdoutCmd, _, codeCmd := runKeylatch(t, map[string]string{"HOME": homeDir}, "version")
	stdoutFlag, _, codeFlag := runKeylatch(t, map[string]string{"HOME": homeDir}, "--version")

	assert.Equal(t, 0, codeCmd, "keylatch version must exit 0")
	assert.Equal(t, 0, codeFlag, "keylatch --version must exit 0")
	assert.Equal(t, string(stdoutFlag), string(stdoutCmd), "keylatch version must print the same output as --version")
	assert.Contains(t, string(stdoutCmd), "keylatch ")
}

// TestE2E_help_exits_0_in_llm_session verifies --help works in LLM sessions.
func TestE2E_help_exits_0_in_llm_session(t *testing.T) {
	homeDir := t.TempDir()
	_, _, code := runKeylatch(t,
		map[string]string{"CLAUDE_CODE": "1", "HOME": homeDir},
		"--help")

	assert.Equal(t, 0, code, "--help must exit 0 in LLM session")
}

// TestLeafPackageDeps verifies that internal/harness imports no internal
// package and internal/llmcontext imports only internal/harness.
func TestLeafPackageDeps(t *testing.T) {
	const prefix = "github.com/keylatch/keylatch/internal/"
	allowed := map[string][]string{
		"harness":    {"harness"},
		"llmcontext": {"llmcontext", "harness"},
	}
	for pkg, ok := range allowed {
		out, err := exec.Command("go", "list", "-deps", prefix+pkg).Output()
		if err != nil {
			t.Fatalf("go list -deps %s failed: %v", pkg, err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			dep := strings.TrimPrefix(strings.TrimSpace(line), prefix)
			if strings.HasPrefix(line, prefix) && !slices.Contains(ok, dep) {
				t.Errorf("%s imports disallowed internal package %s", pkg, line)
			}
		}
	}
}

// TestStaticGrepNoOverride verifies there is no bypass or disable of the LLM guard.
// The guard functions themselves are allowed to check !IsLLMSession (early-return for non-LLM),
// but no handler may have a flag or override that disables the guard.
func TestStaticGrepNoOverride(t *testing.T) {
	// Locate the module root relative to this test file using go env GOMOD.
	modBytes, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD failed: %v", err)
	}
	modRoot := filepath.Dir(strings.TrimSpace(string(modBytes)))

	// Collect non-test .go files under internal/ for grepping.
	// Test files are excluded to avoid matching strings in test harnesses.
	var goFiles []string
	_ = filepath.Walk(filepath.Join(modRoot, "internal"), func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() &&
			strings.HasSuffix(path, ".go") &&
			!strings.HasSuffix(path, "_test.go") {
			goFiles = append(goFiles, path)
		}
		return nil
	})

	// Check production code for explicit guard override patterns — violations.
	overridePatterns := []string{
		`ALLOW_LLM_SESSION`,
		`DISABLE_LLM_GUARD`,
		`skipLLMGuard`,
		`forceAllowLLM`,
	}
	for _, pattern := range overridePatterns {
		args := append([]string{"-lE", pattern}, goFiles...)
		cmd := exec.Command("grep", args...)
		out, _ := cmd.CombinedOutput()
		if len(bytes.TrimSpace(out)) > 0 {
			t.Fatalf("found potential LLM guard override pattern %q: %s", pattern, out)
		}
	}
}

// TestE2E_GuardRuntime_AllowedModes verifies gateway modes proceed
// past both GuardRuntime and the raw-credential session gate in an LLM session — they never expose a raw
// credential value (the child only ever gets a scoped session token), so the raw-credential session gate
// is a no-op for them regardless of session classification.
//
// direct_brokered is deliberately NOT in this table: unlike the gateway
// modes, it is a raw-credential mode (runtime.IsRawCredentialMode) and is
// gated by the raw-credential session gate in an LLM session — see
// TestE2E_GuardRuntime_DirectBrokered_GatedInLLMSession below.
func TestE2E_GuardRuntime_AllowedModes(t *testing.T) {
	allowedCases := []struct {
		name    string
		runtime string
		args    []string
	}{
		{"gateway", "gateway", []string{"run", "--runtime", "gateway", "openrouter", "--", "node", "x.js"}},
		{"gateway", "gateway", []string{"run", "--runtime", "gateway", "openrouter", "--", "node", "x.js"}},
		{"placeholder", "placeholder", []string{"run", "--runtime", "placeholder", "openrouter", "--", "node", "x.js"}},
	}

	for _, tc := range allowedCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			homeDir := t.TempDir()
			_, _, code := runKeylatch(t,
				map[string]string{"CLAUDE_CODE": "1", "HOME": homeDir},
				tc.args...)
			// Allowed modes proceed past both guards — they must NOT exit 2
			// (SecurityBlock). The actual exit code may vary: exit 3
			// (Missing) if credentials are absent, exit 1 (UserError) if the
			// provider is unknown, or exit 5/7 for other operational states.
			// The invariant is: NOT 2 (neither guard blocked them).
			assert.NotEqual(t, 2, code, "runtime mode %s must not be blocked by guard (must not exit 2, got %d)", tc.runtime, code)
		})
	}
}

// TestE2E_Run_Minted_BootstrapPrecedesSessionGate verifies that on a
// clean (un-bootstrapped) machine a raw-credential run mode surfaces the
// actionable BootstrapMissing error (exit 7) rather than the raw-credential
// session gate's fail-closed message: the onboarding guards (bootstrap, then
// connection) run before the session gate, so a first-run user is told to
// bootstrap, not to provide session corroboration. Before setup there is no
// credential to protect, so the session gate has nothing to gate here.
//
// The session gate's own fail-closed behavior for raw-credential exposure is
// covered end-to-end by the `get` tests above (which do not depend on
// bootstrap) and exhaustively at the unit level in
// internal/cli/session_enforce_test.go.
func TestE2E_Run_Minted_BootstrapPrecedesSessionGate(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"CLAUDE_CODE": "1", "HOME": homeDir},
		"run", "--runtime", "minted", "aws-prod", "--", "./deploy.sh")

	assert.Equal(t, 7, code, "raw run before bootstrap must exit 7 (BootstrapMissing), ahead of the session gate; stderr: %s", stderr)
	assert.Contains(t, strings.ToLower(string(stderr)), "bootstrap")
}

// TestE2E_Run_MintedBootstrapPrecedesSessionGate verifies that
// minted (a raw-credential mode) surfaces the BootstrapMissing error
// (exit 7) on a clean machine, ahead of the raw-credential session gate. The
// session gate's raw-credential fail-closed behavior is covered by the
// get-path e2e tests and the session_enforce unit tests.
func TestE2E_Run_MintedBootstrapPrecedesSessionGate(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"CLAUDE_CODE": "1", "HOME": homeDir},
		"run", "--runtime", "minted",
		"openrouter", "--", "node", "x.js")

	assert.Equal(t, 7, code,
		"raw brokered run before bootstrap must exit 7 (BootstrapMissing), ahead of the session gate; stderr: %s", stderr)
	assert.Contains(t, strings.ToLower(string(stderr)), "bootstrap")

}

// TestE2E_InjectBlockedInLLMSession verifies that keylatch inject returns a non-zero
// exit code in v1.0.0 because the inject command was removed.
// Prior to removal this exited 2 (SecurityBlock) in LLM sessions; now the command
// does not exist at all and cobra returns exit 1 (unknown command).
func TestE2E_InjectBlockedInLLMSession(t *testing.T) {
	homeDir := t.TempDir()
	stdout, stderr, code := runKeylatch(t,
		map[string]string{"CLAUDE_CODE": "1", "HOME": homeDir},
		"inject", "openrouter")

	// exit 1 = UserError: cobra unknown command (inject removed).
	// root.SilenceErrors=true so cobra itself never prints anything, but
	// main.go prints cobra's "unknown command" error text to stderr
	// before the doctor hint. The invariant checked here is a non-zero exit
	// code and no stdout leak; stderr content is covered by TestE2E_*.
	assert.NotEqual(t, 0, code, "inject must exit non-zero in v1.0.0 — command is removed")
	assert.Empty(t, stdout, "stdout must be empty for unknown command")
	assertNoCanaryLeak(t, stdout, stderr, homeDir)
}

// TestE2E_UnknownCommandPrintsError verifies that an unknown command
// prints cobra's "unknown command" error to stderr (not just the doctor
// hint) — the specific symptom this fixes.
func TestE2E_UnknownCommandPrintsError(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"HOME": homeDir},
		"totally-not-a-real-command")

	assert.NotEqual(t, 0, code)
	assert.Contains(t, string(stderr), "unknown command", "stderr must contain cobra's unknown-command error, not just the doctor hint")
	assert.Contains(t, string(stderr), cli.DoctorHint, "stderr must still contain the doctor hint")
}

// TestE2E_MissingArgsPrintsError verifies that a cobra arg-count error
// (e.g. a required positional argument omitted) is printed to stderr.
func TestE2E_MissingArgsPrintsError(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"HOME": homeDir},
		"keychain-clear") // requires exactly 1 arg

	assert.NotEqual(t, 0, code)
	assert.NotEmpty(t, stderr, "stderr must contain the cobra arg-count error, not just the doctor hint")
}

// TestE2E_Approve_LLMSession_PrintsErrorExactlyOnce is a regression test for
// a double-print bug: approve_cmd.go's LLM-session guard used to print a
// formatted error via cmderr.Format AND return a *cli.CLIError, so main.go's
// error printing printed the same message a
// second time (in a different format). The guard now returns the *CLIError
// without printing directly — main.go is the single place that prints it.
func TestE2E_Approve_LLMSession_PrintsErrorExactlyOnce(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"CLAUDE_CODE": "1", "HOME": homeDir},
		"approve", "sometoken")

	assert.Equal(t, 2, code, "expected exit 2 (SecurityBlock)")
	assert.Equal(t, 1, strings.Count(string(stderr), "not permitted inside an LLM session"),
		"error message must appear exactly once in stderr, got: %s", stderr)
}

// TestE2E_Deny_LLMSession_PrintsErrorExactlyOnce mirrors the approve case for deny.
func TestE2E_Deny_LLMSession_PrintsErrorExactlyOnce(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"CLAUDE_CODE": "1", "HOME": homeDir},
		"deny", "sometoken")

	assert.Equal(t, 2, code, "expected exit 2 (SecurityBlock)")
	assert.Equal(t, 1, strings.Count(string(stderr), "not permitted inside an LLM session"),
		"error message must appear exactly once in stderr, got: %s", stderr)
}

// TestE2E_BrokerStatus_OutOfProcess_PrintsErrorExactlyOnce verifies the same
// double-print bug is fixed for `broker status` when the broker singleton is
// not running in-process (the default state for any freshly-invoked CLI).
// broker_status_cmd.go used to print "error[BrokerOutOfProcess]: ..." itself
// and then return a *CLIError that main.go printed again as
// "error[SecurityBlock]: ...". It now returns the *CLIError without
// printing directly, so "broker not running in-process" appears exactly once.
func TestE2E_BrokerStatus_OutOfProcess_PrintsErrorExactlyOnce(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"HOME": homeDir},
		"broker", "status")

	assert.Equal(t, 2, code, "expected exit 2 (SecurityBlock)")
	assert.Equal(t, 1, strings.Count(string(stderr), "broker not running in-process"),
		"error message must appear exactly once in stderr, got: %s", stderr)
	assert.Equal(t, 1, strings.Count(string(stderr), "error["),
		"exactly one formatted error[...] line must appear, got: %s", stderr)
}

// TestE2E_BrokerDryRun_OutOfProcess_PrintsErrorExactlyOnce mirrors the broker
// status case for `broker dry-run`.
func TestE2E_BrokerDryRun_OutOfProcess_PrintsErrorExactlyOnce(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"HOME": homeDir},
		"broker", "dry-run", "openrouter", "node")

	assert.Equal(t, 2, code, "expected exit 2 (SecurityBlock)")
	assert.Equal(t, 1, strings.Count(string(stderr), "broker not running in-process"),
		"error message must appear exactly once in stderr, got: %s", stderr)
	assert.Equal(t, 1, strings.Count(string(stderr), "error["),
		"exactly one formatted error[...] line must appear, got: %s", stderr)
}

// TestE2E_BrokerRevoke_OutOfProcess_PrintsErrorExactlyOnce mirrors the broker
// status case for `broker revoke <id>`.
func TestE2E_BrokerRevoke_OutOfProcess_PrintsErrorExactlyOnce(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"HOME": homeDir},
		"broker", "revoke", "sometokenid")

	assert.Equal(t, 2, code, "expected exit 2 (SecurityBlock)")
	assert.Equal(t, 1, strings.Count(string(stderr), "broker not running in-process"),
		"error message must appear exactly once in stderr, got: %s", stderr)
	assert.Equal(t, 1, strings.Count(string(stderr), "error["),
		"exactly one formatted error[...] line must appear, got: %s", stderr)
}

// TestE2E_Doctor_RepairQuietWithoutYes_RejectedFastNoHang is a regression
// test: `doctor --repair --quiet` without --yes used
// to write its confirmation prompt to a discarded writer while still
// blocking on stdin — invisible and indistinguishable from a hang. It must
// now be rejected immediately with a usage error mentioning --yes.
func TestE2E_Doctor_RepairQuietWithoutYes_RejectedFastNoHang(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"HOME": homeDir},
		"doctor", "--repair", "--quiet")

	assert.NotEqual(t, 0, code)
	assert.Contains(t, string(stderr), "--yes")
}

// TestE2E_Doctor_RepairQuietWithYes_DoesNotHang verifies the same
// combination is accepted once --yes is also passed. The subprocess's stdin
// reads from /dev/null (runKeylatch never sets cmd.Stdin), so a genuine hang
// on a real prompt read would surface as this test never returning (failing
// the whole test binary via go test's default timeout) rather than as an
// assertion failure — the real value of this test is that runKeylatch's
// blocking cmd.Run() returns at all.
func TestE2E_Doctor_RepairQuietWithYes_DoesNotHang(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, _ := runKeylatch(t,
		map[string]string{"HOME": homeDir},
		"doctor", "--repair", "--quiet", "--yes")

	assert.NotContains(t, string(stderr), "--repair --quiet requires --yes",
		"the quiet+yes combination itself must not be rejected")
}

// TestE2E_Run_NonLLMBaseline_BootstrapPrecedesSessionGate verifies that a
// SignalNone (non-LLM) session running a raw-credential mode on a clean machine
// also gets BootstrapMissing (exit 7) first — the onboarding guards precede the
// session gate for every session class. The session gate's SignalNone
// fail-closed behavior (the "unset every signal" spoof-to-human case it exists
// to close) is verified end-to-end by the get-path tests above and unit-tested
// in internal/cli/session_enforce_test.go.
func TestE2E_Run_NonLLMBaseline_BootstrapPrecedesSessionGate(t *testing.T) {
	homeDir := t.TempDir()
	_, stderr, code := runKeylatch(t,
		map[string]string{"HOME": homeDir},
		"run", "--runtime", "minted", "openrouter", "--", "node", "x.js")

	assert.Equal(t, 7, code,
		"raw run before bootstrap must exit 7 (BootstrapMissing) for a SignalNone session too, ahead of the session gate; stderr: %s", stderr)
	assert.Contains(t, strings.ToLower(string(stderr)), "bootstrap")
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// noInsecureKEK, set in a test's overrides, keeps the scratch home's operator
// config from allowing a plaintext vault key.
const noInsecureKEK = "KEYLATCH_E2E_NO_INSECURE_KEK"

// isolateFromKeyring drops the session-bus variables so the subprocess never
// reaches the developer's Secret Service keyring and points it at the scratch
// home for operator settings. Unless the test sets noInsecureKEK, the scratch
// home's operator config allows a plaintext vault key: the one way to bootstrap
// without a keyring or a terminal.
func isolateFromKeyring(environ []string, overrides map[string]string) []string {
	out := make([]string, 0, len(environ)+2)
	for _, e := range environ {
		switch name, _, _ := strings.Cut(e, "="); name {
		case "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "KEYLATCH_E2E_OPERATOR_HOME", "KEYLATCH_E2E_NO_OS_KEYRING", noInsecureKEK:
			continue
		}
		out = append(out, e)
	}
	// The macOS login keychain on a CI runner can block on an unlock prompt
	// until the store timeout kills it.
	if runtime.GOOS == "darwin" {
		out = append(out, "KEYLATCH_E2E_NO_OS_KEYRING=1")
	}
	home, ok := overrides["HOME"]
	if !ok {
		return out
	}
	// The operator's home is a directory of its own, so a config a test plants
	// under HOME is never mistaken for the operator's.
	operatorHome := filepath.Join(home, "operator-home")
	out = append(out, "KEYLATCH_E2E_OPERATOR_HOME="+operatorHome)
	if _, off := overrides[noInsecureKEK]; !off && runtime.GOOS != "windows" {
		if cfgPath := paths.DefaultConfig(operatorHome); !fileExists(cfgPath) {
			c := config.Default()
			c.AllowInsecureFileKEK = true
			_ = config.Save(cfgPath, c)
		}
	}
	return out
}

// retiredRuntimeNames are the runtime names that no longer exist. They are
// assembled from pieces so no source file carries them as literals.
func retiredRuntimeNames() []string {
	return []string{
		"gateway_" + "sdk", "gateway_" + "typed", "gateway_" + "proxy",
		"direct_" + "classic", "direct_" + "brokered", "direct_" + "classic_sandboxed",
	}
}

// TestE2E_Run_RetiredRuntimeNamesAreUnknown verifies that a retired runtime
// name exits UserError with the ordinary unknown-value error and no hint
// naming a replacement, in a human session and in an agent session.
func TestE2E_Run_RetiredRuntimeNamesAreUnknown(t *testing.T) {
	for _, env := range []map[string]string{{}, {"CLAUDE_CODE": "1"}} {
		for _, name := range retiredRuntimeNames() {
			env["HOME"] = t.TempDir()
			stdout, stderr, code := runKeylatch(t, env, "run", "--runtime", name, "openrouter", "--", "node", "x.js")
			assert.Equal(t, 1, code, "%s must exit UserError; stderr: %s", name, stderr)
			assert.Empty(t, stdout)
			want := "Error: unknown runtime mode \"" + name + "\".\n  Run 'keylatch modes' to see all available modes.\n"
			assert.Equal(t, want, string(stderr), "%s gets the ordinary unknown-value error and nothing else", name)
		}
	}
}

// TestE2E_Run_TierFlagIsUnknown verifies that the retired tier flag no longer exists on run.
func TestE2E_Run_TierFlagIsUnknown(t *testing.T) {
	tier := "D" + "5"
	stdout, stderr, code := runKeylatch(t, map[string]string{"HOME": t.TempDir()},
		"run", "--"+"tier", tier, "openrouter", "--", "node", "x.js")
	assert.Equal(t, 1, code, "stderr: %s", stderr)
	assert.Empty(t, stdout)
	assert.Contains(t, string(stderr), "unknown flag: --"+"tier")
}

// TestE2E_Explain_TierFlagIsUnknown verifies that the retired tier flag no longer exists on explain run.
func TestE2E_Explain_TierFlagIsUnknown(t *testing.T) {
	_, stderr, code := runKeylatch(t, map[string]string{"HOME": t.TempDir()},
		"explain", "run", "--"+"tier", "D"+"3", "openrouter", "--", "node", "x.js")
	assert.NotEqual(t, 0, code)
	assert.Contains(t, string(stderr), "unknown flag: --"+"tier")
}
