//go:build !windows

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/registry"
)

var (
	buildOnce   sync.Once
	keylatchBin string
	buildErr    error
)

// realKeylatch builds the keylatch binary the way the end-to-end suite does: with the switch that lets a
// test turn the OS keyring off for the process.
func realKeylatch(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the keylatch binary")
	}
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "keylatch-childstore-e2e-*")
		if err != nil {
			buildErr = err
			return
		}
		keylatchBin = filepath.Join(dir, "keylatch")
		out, err := exec.Command("go", "build", "-buildvcs=false", "-tags", "keylatch_e2e", "-o", keylatchBin, "github.com/keylatch/keylatch/cmd/keylatch").CombinedOutput()
		if err != nil {
			buildErr = &buildFailure{err: err, out: string(out)}
		}
	})
	if buildErr != nil {
		t.Fatalf("build keylatch: %v", buildErr)
	}
	return keylatchBin
}

type buildFailure struct {
	err error
	out string
}

func (b *buildFailure) Error() string { return b.err.Error() + "\n" + b.out }

// unsetAgentSignals removes the variables that mark a process as an agent's, which the test's own
// environment may carry, for the length of the test.
func unsetAgentSignals(t *testing.T) {
	t.Helper()
	for _, sig := range llmcontext.Signals {
		if old, ok := os.LookupEnv(sig.EnvKey); ok {
			_ = os.Unsetenv(sig.EnvKey)
			t.Cleanup(func() { _ = os.Setenv(sig.EnvKey, old) })
		}
	}
}

type auditLog struct {
	mu      sync.Mutex
	actions []audit.Action
}

func (a *auditLog) Emit(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.actions = append(a.actions, e.Action)
	return nil
}

func (a *auditLog) count(action audit.Action) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, x := range a.actions {
		if x == action {
			n++
		}
	}
	return n
}

// serveE2E runs a control server whose served verbs are the real keylatch binary, over a socket, and
// returns the lookup a client of it uses.
func serveE2E(t *testing.T, store *daemonStore, log audit.Emitter, bin string) llmcontext.Lookup {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kl")
	if err != nil {
		t.Skipf("no short directory for a socket: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "k.sock")
	ln, err := control.Listen(socket)
	if err != nil {
		t.Skipf("binding Unix sockets is not permitted here: %v", err)
	}
	cfg := control.Config{Env: os.Getenv, Binary: bin, Audit: log}
	if store != nil {
		cfg.ChildStore = store
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = control.NewServer(cfg).Serve(ctx, ln)
	}()
	t.Cleanup(func() { cancel(); <-done })
	vars := map[string]string{"KEYLATCH_SOCKET": socket}
	return func(k string) string { return vars[k] }
}

func seedOpenRouter(t *testing.T) func(backend.Backend) {
	return func(b backend.Backend) {
		if err := registry.InitFromConfig(context.Background(), os.Getenv); err != nil {
			t.Fatal(err)
		}
		_, err := connections.Connect(context.Background(), "openrouter", connections.ConnectOptions{
			NonInteractive: true,
			Fields:         map[string][]byte{"api_key": []byte("fixture-value-not-a-real-key")},
		}, b)
		if err != nil {
			t.Fatalf("seed a connection: %v", err)
		}
	}
}

func runServed(lookup llmcontext.Lookup, args ...string) (out string, code int, handled bool) {
	var stdout, stderr bytes.Buffer
	code, handled = control.Handle(context.Background(), lookup, args, control.IO{Out: &stdout, ErrOut: &stderr})
	return stdout.String() + stderr.String(), code, handled
}

// The real keylatch binary, started by the daemon with no OS keyring to reach, lists and shows connections
// through the daemon's store, and the keychain dialog is shown once for the daemon's lifetime.
func TestServedVerbsOfTheRealBinaryReadThroughTheDaemonOnly(t *testing.T) {
	bin := realKeylatch(t)
	unsetAgentSignals(t)
	protected := macVaultWith(t, seedOpenRouter(t))
	// The verbs the daemon starts can reach no OS keyring: only the descriptor gives them the vault.
	t.Setenv("KEYLATCH_E2E_NO_OS_KEYRING", "1")
	t.Setenv("KEYLATCH_CONFIG_DIR", t.TempDir())
	base := protected.Prompts()

	store := newDaemonStore(llmcontext.DefaultLookup)
	t.Cleanup(store.close)
	log := &auditLog{}
	lookup := serveE2E(t, store, log, bin)

	const rounds = 5
	for i := range rounds {
		out, code, handled := runServed(lookup, "connection", "list")
		if !handled || code != 0 || !strings.Contains(out, "openrouter") || !strings.Contains(out, "(file backend)") {
			t.Fatalf("round %d connection list: handled=%v code=%d\n%s", i, handled, code, out)
		}
		out, code, handled = runServed(lookup, "connection", "show", "openrouter")
		if !handled || code != 0 || strings.Contains(out, "not reachable") {
			t.Fatalf("round %d connection show: handled=%v code=%d\n%s", i, handled, code, out)
		}
		if strings.Contains(out, "fixture-value-not-a-real-key") {
			t.Fatalf("round %d: a secret value reached the output", i)
		}
	}
	if got := protected.Prompts() - base; got != 1 {
		t.Fatalf("%d keychain dialogs for %d served commands; want 1", got, 2*rounds)
	}
	// One decision and one exit per served command, and nothing for the reads. The exit is
	// recorded just after the closing frame is sent, so wait for the last one.
	for range 100 {
		if log.count(audit.ActionRunExited) >= 2*rounds {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d, e := log.count(audit.ActionRunDecided), log.count(audit.ActionRunExited); d != 2*rounds || e != 2*rounds || len(log.actions) != 4*rounds {
		t.Fatalf("audit: %d decided, %d exited, %v", d, e, log.actions)
	}
}

// With no child store the same binary has no way to the vault: this is what the descriptor replaces.
func TestServedVerbsOfTheRealBinaryCannotOpenTheVaultThemselves(t *testing.T) {
	bin := realKeylatch(t)
	unsetAgentSignals(t)
	protected := macVaultWith(t, seedOpenRouter(t))
	t.Setenv("KEYLATCH_E2E_NO_OS_KEYRING", "1")
	t.Setenv("KEYLATCH_CONFIG_DIR", t.TempDir())
	base := protected.Prompts()

	lookup := serveE2E(t, nil, &auditLog{}, bin)
	out, _, handled := runServed(lookup, "connection", "list")
	if !handled || strings.Contains(out, "openrouter") {
		t.Fatalf("handled=%v\n%s", handled, out)
	}
	if protected.Prompts() != base {
		t.Fatal("the binary reached the keychain")
	}
}

// A failed open in the daemon reaches the verb as an error, and the next command asks again.
func TestServedVerbsRetryAfterACancelledDialog(t *testing.T) {
	bin := realKeylatch(t)
	unsetAgentSignals(t)
	protected := macVaultWith(t, seedOpenRouter(t))
	t.Setenv("KEYLATCH_E2E_NO_OS_KEYRING", "1")
	t.Setenv("KEYLATCH_CONFIG_DIR", t.TempDir())
	base := protected.Prompts()

	store := newDaemonStore(llmcontext.DefaultLookup)
	t.Cleanup(store.close)
	lookup := serveE2E(t, store, &auditLog{}, bin)

	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	store.now = clk.now
	protected.DenyPrompts(true)
	if out, _, _ := runServed(lookup, "connection", "list"); strings.Contains(out, "openrouter") {
		t.Fatalf("a cancelled dialog still listed connections:\n%s", out)
	}
	protected.DenyPrompts(false)
	clk.advance(openRetryAfter)
	for i := range 3 {
		out, code, handled := runServed(lookup, "connection", "list")
		if !handled || code != 0 || !strings.Contains(out, "openrouter") {
			t.Fatalf("after the retry, round %d: handled=%v code=%d\n%s", i, handled, code, out)
		}
	}
	if got := protected.Prompts() - base; got != 2 {
		t.Fatalf("%d dialogs; want the cancelled one and one answered", got)
	}
}
