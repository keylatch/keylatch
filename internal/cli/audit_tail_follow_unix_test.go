//go:build unix

package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type caSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *caSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *caSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func caWaitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// tailChild runs `keylatch audit tail -f ...` in a child process, the test binary
// itself started on TestAuditTailFollowHelper, so the interrupt that ends the
// follow goes to the child and never to the test process. The child shares the
// test's environment, and so its vault and audit log.
func tailChild(t *testing.T, args string) (*exec.Cmd, *caSyncBuffer) {
	t.Helper()
	out := &caSyncBuffer{}
	cmd := exec.Command(os.Args[0], "-test.run=^TestAuditTailFollowHelper$") //nolint:gosec // G204: this test binary
	cmd.Env = append(os.Environ(), "KEYLATCH_TAIL_HELPER=1", "KEYLATCH_TAIL_ARGS="+args)
	cmd.Stdout, cmd.Stderr = out, out
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return cmd, out
}

// interruptChild sends SIGINT to the child and waits for it to exit cleanly.
func interruptChild(t *testing.T, cmd *exec.Cmd, what string) {
	t.Helper()
	require.NoError(t, cmd.Process.Signal(syscall.SIGINT))
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal(what + " did not stop on SIGINT")
	}
}

// TestAuditTailFollowHelper is the child of tailChild; run on its own it does nothing.
func TestAuditTailFollowHelper(t *testing.T) {
	args := os.Getenv("KEYLATCH_TAIL_ARGS")
	if os.Getenv("KEYLATCH_TAIL_HELPER") == "" || args == "" {
		t.Skip("only run as the child of another test")
	}
	root := NewRootCommand()
	root.SetArgs(strings.Fields(args))
	require.NoError(t, root.ExecuteContext(context.Background()))
}

func TestAuditTailFollowStreamsNewEventsUntilInterrupted(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	caLogEvents(t, audit.Event{Action: audit.ActionList, Outcome: audit.OutcomeOK, Backend: "earlier"})

	cmd, out := tailChild(t, "audit tail -f")
	caWaitFor(t, func() bool { return strings.Contains(out.String(), "TIMESTAMP") }, "follow header")
	assert.Contains(t, out.String(), "Watching audit log. Press Ctrl-C to stop.")

	caLogEvents(t, audit.Event{Action: audit.ActionRevoke, Outcome: audit.OutcomeDenied, Backend: "followed"})
	caWaitFor(t, func() bool { return strings.Contains(out.String(), "followed") }, "followed event")

	interruptChild(t, cmd, "tail -f")
	assert.NotContains(t, out.String(), "earlier", "follow mode only prints events appended after start")
	assert.Contains(t, out.String(), "revoke")
}

func TestAuditTailFollowJSON(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	caLogEvents(t, audit.Event{Action: audit.ActionList, Outcome: audit.OutcomeOK})

	cmd, out := tailChild(t, "audit tail -f --json")
	// No header in JSON mode, so keep appending until the follower reports one.
	caWaitFor(t, func() bool {
		if strings.Contains(out.String(), `"backend":"json-follow"`) {
			return true
		}
		caLogEvents(t, audit.Event{Action: audit.ActionRead, Outcome: audit.OutcomeOK, Backend: "json-follow"})
		time.Sleep(300 * time.Millisecond)
		return false
	}, "json event")

	interruptChild(t, cmd, "tail -f --json")
	assert.NotContains(t, out.String(), "TIMESTAMP")
}
