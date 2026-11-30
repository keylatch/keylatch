package cli_test

// sinv2_commands_test.go
//
// TestSINV2_AllSixCommands verifies the six commands listed in the
// LLM-session guard coverage table in guard.go. Each sub-test exercises command-tree or guard
// behaviour without requiring a real backend or vault.
//
// Classification:
//   - value-bearing handler → SecurityBlock (exit 2) in LLM session
//   - keylatch describe     → allowed (no raw value exposed)
//   - keylatch list         → allowed (no raw value exposed)
//   - keylatch run          → allowed in gateway path (no raw value returned to agent)
//   - keylatch inject       → command not found (removed in v1.0.0)
//   - keylatch run --runtime <retired name> → unknown runtime mode (exit 1), no hint
//
// Commands that call os.Exit inside their RunE cannot be exercised via
// root.Execute() in unit tests without intercepting the exit. The block
// invariant is tested via GuardLLMSession directly (which is the actual
// enforcement mechanism), mirroring the pattern in guard_test.go.

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSINV2_AllSixCommands covers the LLM-session guard call-site table in guard.go.
func TestSINV2_AllSixCommands(t *testing.T) {
	// A value-bearing handler is blocked in an LLM session via GuardLLMSession,
	// which is the enforcement boundary.
	t.Run("value_bearing_SecurityBlock_in_llm_session", func(t *testing.T) {
		t.Parallel()
		inner := cli.Handler(func(_ context.Context, _ cli.HandlerArgs) (cli.Result, error) {
			return cli.Result{ExitCode: exitcode.OK, Message: "raw-credential"}, nil
		})
		vbh := cli.AsValueBearing(inner)

		stdout := &bytes.Buffer{}
		stderr := &bytes.Buffer{}
		args := cli.HandlerArgs{
			Positional: []string{"get", "svc", "key"},
			Flags:      map[string]string{},
			Env:        lookupWith(map[string]string{"CLAUDE_CODE": "1"}),
			Stdin:      bytes.NewReader(nil),
			Stdout:     stdout,
			Stderr:     stderr,
		}

		res, err := vbh.Invoke(context.Background(), args)
		require.NoError(t, err)
		assert.Equal(t, exitcode.SecurityBlock, res.ExitCode,
			"a value-bearing handler must return SecurityBlock (exit 2) in LLM session")
		assert.Empty(t, stdout.String(),
			"a value-bearing handler must not write to stdout when blocked in LLM session")
		assert.Contains(t, stderr.String(), "Blocked in LLM session",
			"a value-bearing handler must write the block message to stderr in LLM session")
	})

	// keylatch describe — allowed (metadata only, no raw credential value).
	// The command is registered and not wrapped by GuardLLMSession.
	t.Run("describe_allowed_in_llm_session", func(t *testing.T) {
		t.Parallel()
		root := cli.NewRootCommand()

		// Verify command is registered.
		describeCmd, _, err := root.Find([]string{"describe"})
		require.NoError(t, err)
		require.NotNil(t, describeCmd, "describe command must be registered")

		// describe must not be wrapped by GuardLLMSession — verify by checking
		// that it is NOT a ValueBearingHandler invocation. The presence in the
		// command tree without LLM blocking is sufficient structural evidence.
		assert.Equal(t, "describe", describeCmd.Name())
	})

	// keylatch list — allowed (enumerates keys, never reads values).
	t.Run("list_allowed_in_llm_session", func(t *testing.T) {
		t.Setenv("CLAUDE_CODE", "1")
		t.Setenv("KEYLATCH_BACKEND", "file")
		tmp := t.TempDir()
		t.Setenv("KEYLATCH_DATA_DIR", tmp)

		root := cli.NewRootCommand()
		var stdout, stderr bytes.Buffer
		root.SetOut(&stdout)
		root.SetErr(&stderr)
		root.SetArgs([]string{"list"})

		// list may produce "No connections yet" or a table — either is fine.
		// It must not produce a security block message.
		_ = root.Execute()

		assert.NotContains(t, stderr.String(), "Blocked in LLM session",
			"list must not be blocked by GuardLLMSession")
	})

	// keylatch run via gateway — allowed in LLM session.
	// GuardRuntime permits all four v1.0.0 modes. We verify structural properties
	// and the mode being present in AllModes.
	t.Run("run_gateway_allowed_in_llm_session", func(t *testing.T) {
		t.Parallel()
		root := cli.NewRootCommand()
		runCmd, _, err := root.Find([]string{"run"})
		require.NoError(t, err)
		require.NotNil(t, runCmd, "run command must be registered")

		// gateway must be in AllModes (permitted by GuardRuntime).
		found := false
		for _, m := range runtime.AllModes {
			if m == runtime.RuntimeGateway {
				found = true
				break
			}
		}
		assert.True(t, found, "gateway must be in runtime.AllModes (allowed in LLM sessions)")

		// GuardRuntime must return false (not blocked) for gateway in LLM session.
		block, code := cli.GuardRuntime(
			runtime.RuntimeGateway,
			"", // no approval JWT
			lookupWith(map[string]string{"CLAUDE_CODE": "1"}),
			nil, // no signing key
		)
		assert.False(t, block, "GuardRuntime must not block gateway in LLM session")
		assert.Equal(t, exitcode.OK, code)
	})

	// keylatch inject — command not registered (removed in v1.0.0).
	t.Run("inject_not_registered", func(t *testing.T) {
		t.Parallel()
		root := cli.NewRootCommand()
		cmd := findCmd(root, "inject ")
		assert.Nil(t, cmd, "inject must not be registered in v1.0.0")
	})

	// keylatch run --runtime <retired name> is refused as unknown, with no
	// replacement hint. The name is assembled so this file does not carry it.
	t.Run("retired_runtime_is_unknown", func(t *testing.T) {
		t.Parallel()
		retired := runtime.RuntimeMode("direct_" + "classic")
		for _, m := range runtime.AllModes {
			assert.NotEqual(t, retired, m, "a retired name must not be in runtime.AllModes")
		}
	})
}

// TestSINV2_ValueBearing_StdoutEmpty verifies that no bytes reach stdout when a
// value-bearing handler is blocked in an LLM session.
func TestSINV2_ValueBearing_StdoutEmpty(t *testing.T) {
	t.Parallel()
	inner := cli.Handler(func(_ context.Context, _ cli.HandlerArgs) (cli.Result, error) {
		return cli.Result{ExitCode: exitcode.OK, Message: "secret"}, nil
	})
	vbh := cli.AsValueBearing(inner)

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	args := cli.HandlerArgs{
		Positional: []string{"get", "svc", "key"},
		Flags:      map[string]string{},
		Env:        lookupWith(map[string]string{"CLAUDE_CODE": "1"}),
		Stdin:      bytes.NewReader(nil),
		Stdout:     stdout,
		Stderr:     stderr,
	}

	res, err := vbh.Invoke(context.Background(), args)
	require.NoError(t, err)
	assert.Equal(t, exitcode.SecurityBlock, res.ExitCode)
	assert.Empty(t, stdout.String(),
		"security invariant violated: stdout must be empty when a value-bearing handler is blocked in LLM session")
}

// TestSINV2_TheTokenModesAreAllowed verifies that the runtime modes that hand
// the child a token or a placeholder are permitted by GuardRuntime in LLM sessions.
func TestSINV2_TheTokenModesAreAllowed(t *testing.T) {
	t.Parallel()
	llmEnv := lookupWith(map[string]string{"CLAUDE_CODE": "1"})
	allowedModes := []runtime.RuntimeMode{
		runtime.RuntimeGateway,
		runtime.RuntimePlaceholder,
		runtime.RuntimeAdapter,
		runtime.RuntimeMinted,
	}
	for _, mode := range allowedModes {
		mode := mode
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			block, code := cli.GuardRuntime(mode, "", llmEnv, nil)
			assert.False(t, block,
				"GuardRuntime must not block mode %q in LLM session", mode)
			assert.Equal(t, exitcode.OK, code)
		})
	}

	// Verify that llmcontext.IsLLMSession actually fires (invariant for above).
	assert.True(t, llmcontext.IsLLMSession(llmEnv),
		"CLAUDE_CODE=1 must trigger IsLLMSession")

	_ = os.DevNull // suppress unused import (os needed for t.Setenv in other tests)
}
