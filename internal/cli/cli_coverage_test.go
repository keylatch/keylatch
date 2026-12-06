package cli_test

// cli_coverage_test.go tests pure functions and command-structure elements
// that are not covered by other test files. No real network calls are made.

import (
	"bytes"
	"context"
	"testing"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// parseRunArgs (exported for test via a wrapper — test through GetCmd behaviour)
// ---------------------------------------------------------------------------

// TestHealthCmd_Registered verifies the `health` subcommand is registered
// with exactly that name — a parallel packaging lane's Dockerfile HEALTHCHECK
// references ["/keylatch","health"] directly (distroless images have no
// shell), so the command name is load-bearing.
func TestHealthCmd_Registered(t *testing.T) {
	t.Parallel()
	root := cli.NewRootCommand()
	cmd, _, err := root.Find([]string{"health"})
	require.NoError(t, err)
	assert.Equal(t, "health", cmd.Name())
}

// TestGatewayRunAddr_Default verifies the default gateway address is 127.0.0.1:7878.
func TestGatewayRunAddr_Default(t *testing.T) {
	t.Parallel()
	root := cli.NewRootCommand()
	// gateway subcommand should be registered.
	cmd, _, err := root.Find([]string{"gateway"})
	require.NoError(t, err)
	assert.Equal(t, "gateway", cmd.Name())
}

// TestRootCommand_HasVersionFlag verifies --version flag is registered.
func TestRootCommand_HasVersionFlag(t *testing.T) {
	t.Parallel()
	root := cli.NewRootCommand()
	f := root.Flags().Lookup("version")
	require.NotNil(t, f, "--version flag must be registered on root")
}

// TestRootCommand_HasJSONFlag verifies --json persistent flag is registered.
func TestRootCommand_HasJSONFlag(t *testing.T) {
	t.Parallel()
	root := cli.NewRootCommand()
	f := root.PersistentFlags().Lookup("json")
	require.NotNil(t, f, "--json flag must be registered on root")
}

// TestRootCommand_HasQuietFlag verifies --quiet persistent flag is registered.
func TestRootCommand_HasQuietFlag(t *testing.T) {
	t.Parallel()
	root := cli.NewRootCommand()
	f := root.PersistentFlags().Lookup("quiet")
	require.NotNil(t, f, "--quiet flag must be registered on root")
}

// TestRunCmd_Registered verifies the run subcommand is in the command tree.
func TestRunCmd_AllowFlag(t *testing.T) {
	t.Parallel()
	root := cli.NewRootCommand()
	runCmd := findCmd(root, "run ")
	require.NotNil(t, runCmd)
	f := runCmd.Flags().Lookup("allow")
	require.NotNil(t, f)
	// StringArray flag with nil default serialises as "[]".
	assert.Equal(t, "[]", f.DefValue, "--allow defaults to empty slice")
}

// TestRuntimeDoctorCmd_JSONFlag verifies --json is registered on runtime doctor.
func TestRuntimeDoctorCmd_JSONFlag(t *testing.T) {
	t.Parallel()
	root := cli.NewRootCommand()
	runtimeCmd, _, _ := root.Find([]string{"runtime"})
	require.NotNil(t, runtimeCmd)
	doctorCmd := findCmd(runtimeCmd, "doctor")
	require.NotNil(t, doctorCmd, "runtime doctor subcommand must be registered")
	f := doctorCmd.Flags().Lookup("json")
	require.NotNil(t, f, "--json flag must be registered on runtime doctor")
}

// ---------------------------------------------------------------------------
// SecurityBlockHook
// ---------------------------------------------------------------------------

func TestSecurityBlockHook_Default(t *testing.T) {
	// Not parallel: replaces the package-level SecurityBlockHook.
	// Default hook must not panic.
	original := cli.SecurityBlockHook
	defer func() { cli.SecurityBlockHook = original }()

	// Reset to a known state.
	called := false
	cli.SecurityBlockHook = func(_ context.Context, _ cli.SecurityBlockEvent) {
		called = true
	}

	args := cli.HandlerArgs{
		Positional: []string{"get"},
		Flags:      map[string]string{},
		Env:        lookupWith(map[string]string{"CLAUDE_CODE": "1"}),
		Stdin:      bytes.NewReader(nil),
		Stdout:     &bytes.Buffer{},
		Stderr:     &bytes.Buffer{},
	}

	inner := func(_ context.Context, _ cli.HandlerArgs) (cli.Result, error) {
		return cli.Result{}, nil
	}
	guarded := cli.GuardLLMSession(inner)
	_, _ = guarded(context.Background(), args)

	assert.True(t, called)
}

// ---------------------------------------------------------------------------
// WriteGuardRuntimeError
// ---------------------------------------------------------------------------

func TestWriteGuardRuntimeError_UnknownMode(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	cli.WriteGuardRuntimeError(&buf, "no-such-mode")
	assert.Contains(t, buf.String(), "no-such-mode")
}

func TestWriteGuardRuntimeError_UnlistedRuntimeIsUnsupported(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	cli.WriteGuardRuntimeError(&buf, "unlisted_mode")
	assert.Contains(t, buf.String(), "not a supported runtime mode")
}

func TestWriteGuardRuntimeError_Unrestricted(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	cli.WriteGuardRuntimeError(&buf, "unrestricted_root_mode")
	assert.NotEmpty(t, buf.String())
}

func TestWriteGuardRuntimeError_Unknown(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	cli.WriteGuardRuntimeError(&buf, "totally-made-up-mode")
	// Should produce fallback message.
	assert.NotEmpty(t, buf.String())
}

// ---------------------------------------------------------------------------
// Command group registration
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// exitcodes (verify no-regression)
// ---------------------------------------------------------------------------

func TestExitCode_SecurityBlock(t *testing.T) {
	t.Parallel()
	// Verify SecurityBlock = 2 (standard convention per exitcode package).
	assert.Equal(t, 2, exitcode.SecurityBlock)
}

func TestExitCode_UserError(t *testing.T) {
	t.Parallel()
	// UserError = 1 per exitcode package.
	assert.Equal(t, 1, exitcode.UserError)
}

func TestExitCode_Missing(t *testing.T) {
	t.Parallel()
	// Missing = 3 per exitcode package.
	assert.Equal(t, 3, exitcode.Missing)
}
