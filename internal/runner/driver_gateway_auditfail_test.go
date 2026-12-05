//go:build !windows

package runner_test

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/runner"
	"github.com/keylatch/keylatch/internal/runtime"
)

// downEmitter is a log in its failed state.
type downEmitter struct{ emitted int }

func (e *downEmitter) Emit(context.Context, audit.Event) error {
	e.emitted++
	return audit.ErrUnavailable
}

func (*downEmitter) Ready() error { return audit.ErrUnavailable }

// writeOnlyFailEmitter cannot tell whether it is ready; only its write fails.
type writeOnlyFailEmitter struct{}

func (writeOnlyFailEmitter) Emit(context.Context, audit.Event) error { return audit.ErrUnavailable }

func TestGatewayDriverRunsNothingWhileTheAuditLogIsDown(t *testing.T) {
	for name, emitter := range map[string]audit.Emitter{
		"a log that reports itself unavailable":      &downEmitter{},
		"a log whose canary event cannot be written": writeOnlyFailEmitter{},
	} {
		t.Run(name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "ran")
			d := runner.NewGatewayDriverWithSettings(&mockGatewayServer{addr: "127.0.0.1:17999", running: true}, mxKey(t),
				filepath.Join(t.TempDir(), "tok.json"), runtime.EffectiveSettings{CanaryInjectionEnabled: true}, emitter)

			rec, err := d.Run(context.Background(), runner.ExecRequest{
				Command: []string{"sh", "-c", "touch " + marker},
				Stdout:  &bytes.Buffer{},
				Stderr:  &bytes.Buffer{},
				Stdin:   strings.NewReader(""),
			}, sdkTmpl())
			require.Error(t, err)
			assert.ErrorIs(t, err, audit.ErrUnavailable)
			assert.Equal(t, "audit_unavailable", rec.PolicyDecision)
			assert.NoFileExists(t, marker, "the command was started without an audit trail")
		})
	}
}
