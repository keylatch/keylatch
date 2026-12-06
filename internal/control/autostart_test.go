//go:build !windows

package control

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// world is a machine with no daemon on its control socket. StartDaemon, when
// set, is what the thin client calls to start one.
type world struct {
	t      *testing.T
	mu     sync.Mutex
	vars   map[string]string
	starts int
	// start runs in place of the daemon starter; it may bring a daemon up.
	start func(w *world) error
}

func newWorld(t *testing.T) *world {
	t.Helper()
	dir, err := shortDir(t)
	require.NoError(t, err)
	w := &world{t: t, vars: map[string]string{
		"KEYLATCH_SOCKET":     filepath.Join(dir, "none.sock"),
		"KEYLATCH_CONFIG_DIR": filepath.Join(dir, "state"),
	}}
	prev := StartDaemon
	StartDaemon = func(_ llmcontext.Lookup, _ io.Writer) error {
		w.mu.Lock()
		w.starts++
		start := w.start
		w.mu.Unlock()
		if start == nil {
			return nil
		}
		return start(w)
	}
	t.Cleanup(func() { StartDaemon = prev })
	return w
}

func (w *world) lookup(k string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.vars[k]
}

func (w *world) set(k, v string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.vars[k] = v
}

// daemonAppears makes the starter bring up a daemon that runs script for served verbs.
func (w *world) daemonAppears(script string, tune func(*Config)) {
	w.start = func(w *world) error {
		_, vars := startDaemonWith(w.t, "", script, tune)
		for k, v := range vars {
			w.set(k, v)
		}
		return nil
	}
}

func (w *world) handle(args ...string) (stdout, stderr string, code int, handled bool) {
	var out, errOut bytes.Buffer
	code, handled = Handle(context.Background(), w.lookup, args, IO{Out: &out, ErrOut: &errOut})
	return out.String(), errOut.String(), code, handled
}

// shortDir is a directory whose path is short enough for a Unix socket.
func shortDir(t *testing.T) (string, error) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kl")
	if err == nil {
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	return dir, err
}

const echoScript = "#!/bin/sh\necho \"ran:$*\"\nexit ${EXIT:-0}\n"

func TestAutoStartRoutesAVaultReadingCommandThroughTheNewDaemon(t *testing.T) {
	for name, args := range map[string][]string{
		"connection list": {"connection", "list"},
		"connection show": {"connection", "show", "demo"},
		"run --action":    {"run", "demo", "--action", "list"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.daemonAppears(echoScript, nil)
			out, errOut, code, handled := w.handle(args...)
			require.True(t, handled, "stderr=%q", errOut)
			assert.Equal(t, 0, code)
			assert.Contains(t, out, "ran:")
			assert.Equal(t, 1, w.starts)

			// The daemon is up: later commands do not start another.
			_, _, _, handled = w.handle(args...)
			assert.True(t, handled)
			assert.Equal(t, 1, w.starts, "a running daemon is used, not started again")
		})
	}
}

func TestAutoStartRoutesARunSession(t *testing.T) {
	w := newWorld(t)
	w.daemonAppears(echoScript, nil)
	_, errOut, _, handled := w.handle("run", "--runtime", "gateway", "demo", "--", "true")
	assert.True(t, handled, "a run the daemon can take goes to it: %q", errOut)
	assert.Equal(t, 1, w.starts)
}

func TestAutoStartIsNotAskedForOtherCommands(t *testing.T) {
	for name, args := range map[string][]string{
		"a write":                   {"connection", "add", "demo"},
		"connection remove":         {"connection", "remove", "demo"},
		"a value verb":              {"config", "backup"},
		"doctor reads no vault":     {"doctor"},
		"policy check":              {"policy", "check"},
		"run --dry-run":             {"run", "demo", "--dry-run", "--", "true"},
		"a harness run":             {"run", "demo", "--agent", "x", "--", "true"},
		"--no-daemon-start":         {"run", "--no-daemon-start", "demo", "--", "true"},
		"--no-daemon-start, action": {"run", "demo", "--action", "list", "--no-daemon-start"},
		"help":                      {"run", "--help"},
		"--allow stays local":       {"run", "--allow", "api.example.com", "demo", "--", "true"},
		"--mode stays local":        {"run", "--mode", "gateway", "demo", "--", "true"},
		"no command":                {"run", "demo"},
		"remote action":             {"run", "demo", "--action", "list", "--remote", "https://example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.daemonAppears(echoScript, nil)
			_, errOut, _, handled := w.handle(args...)
			assert.False(t, handled, "the command must run locally: %q", errOut)
			assert.Zero(t, w.starts, "no daemon is started for it")
		})
	}
}

func TestAutoStartIsNotAskedWhenTheFlagFollowsTheChildCommand(t *testing.T) {
	// A flag after "--" belongs to the child: it does not stop the start.
	w := newWorld(t)
	w.daemonAppears(echoScript, nil)
	_, _, _, handled := w.handle("run", "--runtime", "gateway", "demo", "--", "tool", "--no-daemon-start")
	assert.True(t, handled)
	assert.Equal(t, 1, w.starts)
}

func TestAutoStartIsNotAskedWithLocalMode(t *testing.T) {
	w := newWorld(t)
	w.set("KEYLATCH_LOCAL", "1")
	_, _, _, handled := w.handle("connection", "list")
	assert.False(t, handled)
	assert.Zero(t, w.starts)
}

func TestAutoStartIsNeverAskedForAnAgent(t *testing.T) {
	for name, marker := range map[string]string{
		"a marked session": "KEYLATCH_AGENT_SESSION",
		"claude code":      "CLAUDECODE",
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.daemonAppears(echoScript, nil)
			w.set(marker, "1")
			for _, args := range [][]string{{"connection", "list"}, {"run", "demo", "--action", "list"}, {"run", "demo", "--", "true"}} {
				_, _, _, handled := w.handle(args...)
				assert.False(t, handled, "%v", args)
			}
			assert.Zero(t, w.starts, "a daemon was started for an agent")
		})
	}
}

func TestAutoStartIsNotAskedWithABrokerInstalled(t *testing.T) {
	dir, err := shortDir(t)
	require.NoError(t, err)
	sock := filepath.Join(dir, "broker.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Skipf("binding Unix sockets is not permitted here: %v", err)
	}
	ln.SetUnlinkOnClose(false)
	_ = ln.Close()

	called := 0
	prev := StartDaemon
	StartDaemon = func(llmcontext.Lookup, io.Writer) error { called++; return nil }
	t.Cleanup(func() { StartDaemon = prev })
	lookup := lookupOf(map[string]string{"KEYLATCH_BROKER_SOCKET": sock})
	assert.True(t, BrokerInstalled(lookup))
	assert.Nil(t, startDaemonFor(lookup, RouteExec, "connection", []string{"list"}, IO{ErrOut: &bytes.Buffer{}}))
	assert.Zero(t, called)

	// With the broker down Handle refuses and never starts a user daemon.
	var out, errOut bytes.Buffer
	code, handled := Handle(context.Background(), lookup, []string{"connection", "list"}, IO{Out: &out, ErrOut: &errOut})
	assert.True(t, handled)
	assert.Equal(t, exitcode.OperationFailed, code)
	assert.Zero(t, called)
}

func TestAutoStartFailureFallsBackToTheLocalPath(t *testing.T) {
	w := newWorld(t)
	w.start = func(*world) error { return errors.New("keylatchd did not answer in time") }
	out, errOut, _, handled := w.handle("connection", "list")
	assert.False(t, handled, "the command runs locally, once")
	assert.Empty(t, out)
	assert.Contains(t, errOut, "keylatchd did not answer in time")
	assert.Contains(t, errOut, "continuing without it")
	assert.Equal(t, 1, w.starts)
}

func TestAutoStartDeclinedIsSilent(t *testing.T) {
	w := newWorld(t)
	w.start = func(*world) error { return ErrStartDeclined }
	_, errOut, _, handled := w.handle("connection", "list")
	assert.False(t, handled)
	assert.Empty(t, errOut)
}

func TestAutoStartThatNeverAnswersFallsBack(t *testing.T) {
	w := newWorld(t)
	w.start = func(*world) error { return nil } // reports success, but no daemon is there
	_, _, _, handled := w.handle("run", "demo", "--action", "list")
	assert.False(t, handled, "nothing answered, so nothing ran, so the local path may run it")
}

// Once a daemon has answered, a failure is its answer and the command is not run again here.
func TestAutoStartDoesNotRunACommandTwice(t *testing.T) {
	w := newWorld(t)
	w.daemonAppears("#!/bin/sh\necho ran >> \""+filepath.Join(t.TempDir(), "log")+"\"\nexit 7\n", nil)
	_, _, code, handled := w.handle("connection", "list")
	assert.True(t, handled)
	assert.Equal(t, 7, code)
	assert.Equal(t, 1, w.starts)
}

// A daemon that answers with a version it cannot serve is an answer too: the error is reported
// and the command does not run in this process.
func TestAutoStartedDaemonOfAnotherVersionIsReportedNotBypassed(t *testing.T) {
	setVersions(t, "0.2.0", "0.1.2")
	w := newWorld(t)
	w.daemonAppears(echoScript, nil)
	out, errOut, code, handled := w.handle("connection", "list")
	assert.True(t, handled)
	assert.Equal(t, exitcode.OperationFailed, code)
	assert.Empty(t, out)
	assert.True(t, strings.Contains(errOut, "restart keylatchd"), "stderr=%q", errOut)
}

// A daemon without a child store, as an older release runs, still serves: its verbs open the vault themselves.
func TestAutoStartedDaemonWithoutAChildStoreStillServes(t *testing.T) {
	w := newWorld(t)
	w.daemonAppears("#!/bin/sh\necho \"fd:$KEYLATCH_BROKER_STORE_FD\"\n", nil)
	out, _, code, handled := w.handle("connection", "list")
	assert.True(t, handled)
	assert.Equal(t, 0, code)
	assert.Equal(t, "fd:\n", out)
}

// A bound socket whose daemon never answers is not a started daemon: nothing ran, so the local path may.
func TestAutoStartWithASocketThatNeverAnswersFallsBack(t *testing.T) {
	for _, args := range [][]string{{"connection", "list"}, {"run", "demo", "--", "true"}} {
		w := newWorld(t)
		w.start = func(w *world) error {
			ln, err := net.Listen("unix", w.lookup("KEYLATCH_SOCKET"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					_ = c.Close() // bound, then dead before it serves
				}
			}()
			return nil
		}
		_, _, _, handled := w.handle(args...)
		assert.False(t, handled, "%v", args)
		assert.Equal(t, 1, w.starts)
	}
}

func TestPingNeedsARealReply(t *testing.T) {
	ping := func(t *testing.T) {
		_, vars := startDaemon(t, "")
		c, err := NewClient(lookupOf(vars))
		require.NoError(t, err)
		assert.NoError(t, c.Ping())
	}
	t.Run("same version", ping)
	// The versions are set before the daemon starts, so its cleanup stops the
	// server before they are restored.
	t.Run("a daemon of another version still answers", func(t *testing.T) {
		setVersions(t, "0.2.0", "0.1.2")
		ping(t)
	})
}

func TestPingFailsOnASocketWithNoDaemonBehindIt(t *testing.T) {
	dir, err := shortDir(t)
	require.NoError(t, err)
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	c, err := NewClient(lookupOf(map[string]string{"KEYLATCH_SOCKET": sock}))
	require.NoError(t, err, "the socket accepts connections")
	assert.Error(t, c.Ping())
}

// Two daemons starting together over a stale socket: exactly one binds.
func TestConcurrentListenLeavesOneDaemon(t *testing.T) {
	dir, err := shortDir(t)
	require.NoError(t, err)
	sock := filepath.Join(dir, "s", "k.sock")
	stale, err := Listen(sock)
	require.NoError(t, err)
	stale.SetUnlinkOnClose(false)
	_ = stale.Close() // the file stays, nobody listens

	const racers = 12
	var wg sync.WaitGroup
	var mu sync.Mutex
	var winners []*net.UnixListener
	start := make(chan struct{})
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ln, err := Listen(sock); err == nil {
				mu.Lock()
				winners = append(winners, ln)
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	for _, ln := range winners {
		t.Cleanup(func() { _ = ln.Close() })
	}
	assert.Len(t, winners, 1, "only one daemon may own the socket")
}
