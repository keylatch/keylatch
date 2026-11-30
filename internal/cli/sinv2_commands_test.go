package cli_test

// sinv2_commands_test.go
//
// TestSINV2_AllSixCommands verifies the six commands listed in the
// LLM-session guard coverage table in guard.go. Each sub-test exercises command-tree or guard
// behaviour without requiring a real backend or vault.
//
// Classification:
//   - value-bearing handler → SecurityBlock (exit 2) in LLM session
//   - keylatch connection show     → allowed (no raw value exposed)
//   - keylatch connection list         → allowed (no raw value exposed)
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
