//go:build !windows

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/egress/session"
	"github.com/keylatch/keylatch/internal/exitcode"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func egressDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "kl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func egressPolicy(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "policy.yaml")
	require.NoError(t, os.WriteFile(p, []byte("version: 1\nallow: [registry.example.com]\n"), 0o600))
	return p
}

func runEgress(ctx context.Context, out *lockedBuffer, args ...string) error {
	cmd := newEgressCmd()
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetOut(out)
	cmd.SetErr(out)
	cmd.SetArgs(args)
	return cmd.ExecuteContext(ctx)
}

func exitCodeOf(t *testing.T, err error) int {
	t.Helper()
	var ce *CLIError
	require.ErrorAs(t, err, &ce)
	return ce.Code
}

func TestEgressServeRefusesWithoutAnAuditLog(t *testing.T) {
	dir := egressDir(t)
	prev := openAuditLoggerFn
	openAuditLoggerFn = func() (*audit.Logger, func(), error) { return nil, nil, os.ErrPermission }
	t.Cleanup(func() { openAuditLoggerFn = prev })

	err := runEgress(t.Context(), &lockedBuffer{}, "serve", "--policy", egressPolicy(t, dir),
		"--listen", "unix:"+filepath.Join(dir, "l.sock"), "--control", "unix:"+filepath.Join(dir, "c.sock"))
	require.Error(t, err)
	assert.Equal(t, exitcode.SecurityBlock, exitCodeOf(t, err))
	assert.Contains(t, err.Error(), "audit")
	_, statErr := os.Stat(filepath.Join(dir, "l.sock"))
	assert.True(t, os.IsNotExist(statErr), "nothing is served without an audit trail")
}

func TestEgressServeRefusesBadInput(t *testing.T) {
	dir := egressDir(t)
	policy := egressPolicy(t, dir)
	l, c := "unix:"+filepath.Join(dir, "l.sock"), "unix:"+filepath.Join(dir, "c.sock")
	for name, args := range map[string][]string{
		"same socket":    {"--policy", policy, "--listen", l, "--control", l},
		"missing policy": {"--policy", filepath.Join(dir, "none.yaml"), "--listen", l, "--control", c},
		"no policy flag": {"--listen", l, "--control", c},
		"no unix prefix": {"--policy", policy, "--listen", filepath.Join(dir, "l.sock"), "--control", c},
		"no control":     {"--policy", policy, "--listen", l},
		"invalid policy": {"--policy", func() string {
			p := filepath.Join(dir, "bad.yaml")
			_ = os.WriteFile(p, []byte("version: 7\n"), 0o600)
			return p
		}(), "--listen", l, "--control", c},
		"unexpected args": {"--policy", policy, "--listen", l, "--control", c, "extra"},
	} {
		err := runEgress(t.Context(), &lockedBuffer{}, append([]string{"serve"}, args...)...)
		require.Error(t, err, name)
	}
	err := runEgress(t.Context(), &lockedBuffer{}, "serve", "--policy", policy, "--listen", l, "--control", l)
	assert.Equal(t, exitcode.UserError, exitCodeOf(t, err))
}

func TestEgressServeAndInspect(t *testing.T) {
	events, _ := capturedAudit(t)
	dir := egressDir(t)
	listen, ctl := filepath.Join(dir, "l.sock"), filepath.Join(dir, "c.sock")

	out := &lockedBuffer{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runEgress(ctx, out, "serve", "--policy", egressPolicy(t, dir), "--listen", "unix:"+listen, "--control", "unix:"+ctl)
	}()
	require.Eventually(t, func() bool { return strings.Contains(out.String(), "\n") }, 5*time.Second, 10*time.Millisecond)
	var ready struct {
		Event, Session string
		ExpiresAt      time.Time `json:"expires_at"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.SplitN(out.String(), "\n", 2)[0]), &ready))
	assert.Equal(t, "ready", ready.Event)
	assert.NotEmpty(t, ready.Session)
	assert.True(t, ready.ExpiresAt.After(time.Now()))

	inspect := func(args ...string) map[string]any {
		o := &lockedBuffer{}
		require.NoError(t, runEgress(t.Context(), o, append([]string{"inspect", "--control", "unix:" + ctl}, args...)...))
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(o.String()), &m), o.String())
		return m
	}
	st := inspect()
	assert.Equal(t, session.StatsSchema, st["schema"])
	assert.Equal(t, ready.Session, st["session"])
	assert.Equal(t, session.StateOpen, st["state"])

	pol := inspect("--policy")
	assert.Equal(t, []any{"registry.example.com"}, pol["allow"])
	assert.Equal(t, false, pol["plain_http"])

	chk := inspect("--check", "registry.example.com")
	assert.Equal(t, "tunnel", chk["decision"])
	chk = inspect("--check", "evil.example.com:443")
	assert.Equal(t, "deny", chk["decision"])
	assert.Equal(t, "not_allowed", chk["reason"])

	for _, args := range [][]string{
		{"--check", "a.example.com", "--policy"},
		{"--resolve"},
		{"--control", "/no/prefix"},
	} {
		err := runEgress(t.Context(), &lockedBuffer{}, append([]string{"inspect", "--control", "unix:" + ctl}, args...)...)
		assert.Error(t, err, args)
	}
	err := runEgress(t.Context(), &lockedBuffer{}, "inspect", "--control", "unix:"+filepath.Join(dir, "gone.sock"))
	assert.Equal(t, exitcode.BackendUnavailable, exitCodeOf(t, err))

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop")
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 2, "the ready line and the final stats")
	var final session.Stats
	require.NoError(t, json.Unmarshal([]byte(lines[1]), &final))
	assert.Equal(t, session.StateClosed, final.State)
	assert.Equal(t, "signal", final.CloseReason)

	var sessionEvents []string
	for _, e := range events() {
		if e.Action == audit.ActionEgressSession {
			sessionEvents = append(sessionEvents, e.Extra["reason"].(string))
		}
	}
	assert.Equal(t, []string{"opened", "closed"}, sessionEvents)
}

func TestEgressRunsInProcess(t *testing.T) {
	for _, args := range [][]string{
		{"gateway", "egress", "serve", "--policy", "p", "--listen", "unix:/a", "--control", "unix:/b"},
		{"gateway", "egress", "inspect", "--control", "unix:/b"},
		{"gateway", "egress"},
	} {
		assert.Equal(t, control.RouteLocal, control.RouteOf(args[0], args[1:]), args)
	}
}

func TestEgressServeHostFailuresAreNotUsageErrors(t *testing.T) {
	dir := egressDir(t)
	capturedAudit(t)
	err := runEgress(t.Context(), &lockedBuffer{}, "serve", "--policy", egressPolicy(t, dir),
		"--listen", "unix:"+filepath.Join(dir, "missing", "l.sock"), "--control", "unix:"+filepath.Join(dir, "c.sock"))
	require.Error(t, err)
	assert.Equal(t, exitcode.RuntimeNotAvailable, exitCodeOf(t, err))
	_, statErr := os.Stat(filepath.Join(dir, "c.sock"))
	assert.True(t, os.IsNotExist(statErr))
}
