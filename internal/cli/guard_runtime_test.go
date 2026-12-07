package cli_test

import (
	"bytes"
	"testing"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/runtime"
	"github.com/stretchr/testify/assert"
)

// 10-cell matrix test: IsLLMSession(2) × RuntimeMode(5) = 10 cells.
// RuntimeMode(5) = gateway, placeholder, adapter, minted, contained.
const expectedCells = 2 * 5 // 10

func TestGuardRuntimeMatrix(t *testing.T) {
	t.Parallel()

	type cell struct {
		isLLM     bool
		mode      runtime.RuntimeMode
		wantBlock bool
		wantCode  int
	}

	var cells []cell
	for _, isLLM := range []bool{true, false} {
		for _, mode := range runtime.AllModes {
			wantBlock := false
			wantCode := exitcode.OK

			if isLLM {
				switch mode {
				case runtime.RuntimeGateway,
					runtime.RuntimePlaceholder,
					runtime.RuntimeAdapter,
					runtime.RuntimeMinted:
					wantBlock = false
				default:
					wantBlock = true
					wantCode = exitcode.SecurityBlock
				}
			}

			cells = append(cells, cell{isLLM, mode, wantBlock, wantCode})
		}
	}

	assert.Len(t, cells, expectedCells, "matrix must have exactly %d cells", expectedCells)

	for _, c := range cells {
		c := c
		env := func(k string) string {
			if c.isLLM && k == "CLAUDE_CODE" {
				return "1"
			}
			return ""
		}
		t.Run("", func(t *testing.T) {
			t.Parallel()

			stderr := &bytes.Buffer{}
			block, code := cli.GuardRuntime(c.mode, llmcontext.Lookup(env))

			assert.Equal(t, c.wantBlock, block, "mode=%s isLLM=%v", c.mode, c.isLLM)
			assert.Equal(t, c.wantCode, code, "mode=%s isLLM=%v", c.mode, c.isLLM)

			if block {
				cli.WriteGuardRuntimeError(stderr, c.mode)
				assert.NotEmpty(t, stderr.String(), "stderr must have message when blocked")
			}
		})
	}
}

func TestGuardRuntimeMatrix_NoOutputWhenAllowed(t *testing.T) {
	t.Parallel()
	env := func(k string) string {
		if k == "CLAUDE_CODE" {
			return "1"
		}
		return ""
	}

	for _, mode := range []runtime.RuntimeMode{
		runtime.RuntimeGateway,
		runtime.RuntimePlaceholder,
		runtime.RuntimeAdapter,
		runtime.RuntimeMinted,
	} {
		block, code := cli.GuardRuntime(mode, llmcontext.Lookup(env))
		assert.False(t, block, "mode %s must be allowed in LLM session", mode)
		assert.Equal(t, exitcode.OK, code)
	}
}

// TestGuardRuntime_UnknownMode_SecurityBlock verifies that an unknown/removed mode
// is denied defensively in LLM sessions.
func TestGuardRuntime_UnknownMode_SecurityBlock(t *testing.T) {
	t.Parallel()

	llmEnv := llmcontext.Lookup(func(k string) string {
		if k == "CLAUDE_CODE" {
			return "1"
		}
		return ""
	})

	block, code := cli.GuardRuntime("unknown_mode_xyz", llmEnv)
	assert.True(t, block, "unknown mode must be denied in LLM session")
	assert.Equal(t, exitcode.SecurityBlock, code)
}
