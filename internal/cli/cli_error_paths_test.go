package cli

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type caFailingWriter struct{}

func (caFailingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

type caFailingReader struct{}

func (caFailingReader) Read([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestReadFieldFromStdin(t *testing.T) {
	_, err := readFieldFromStdin(caFailingReader{})
	assert.ErrorContains(t, err, "reading stdin: broken pipe")
}

func TestStdinIsTTYFalseForFile(t *testing.T) {
	caSwapStdin(t, "x")
	assert.False(t, stdinIsTTY())
}

func TestNewInsecureArgv(t *testing.T) {
	e := NewInsecureArgv("value for %s passed on argv", "api_key")
	assert.Equal(t, "InsecureArgv", e.Class)
	assert.Equal(t, exitcode.InsecureArgv, e.Code)
	assert.Equal(t, "value for api_key passed on argv", e.Message)
}

func TestGuardLLMSessionReportsUnknownCommandWithoutArgs(t *testing.T) {
	orig := SecurityBlockHook
	t.Cleanup(func() { SecurityBlockHook = orig })
	var got []SecurityBlockEvent
	SecurityBlockHook = func(_ context.Context, e SecurityBlockEvent) { got = append(got, e) }

	innerCalled := false
	h := GuardLLMSession(func(context.Context, HandlerArgs) (Result, error) {
		innerCalled = true
		return Result{}, nil
	})
	var stdout, stderr bytes.Buffer
	lookup := func(k string) string {
		if k == "CLAUDECODE" {
			return "1"
		}
		return ""
	}
	res, err := h(context.Background(), HandlerArgs{Env: lookup, Stdout: &stdout, Stderr: &stderr})
	require.NoError(t, err)
	assert.Equal(t, exitcode.SecurityBlock, res.ExitCode)
	assert.False(t, innerCalled)
	assert.Empty(t, stdout.String())
	assert.Contains(t, stderr.String(), "Detected via: CLAUDECODE")
	require.Len(t, got, 1)
	assert.Equal(t, "unknown", got[0].Command)
}
