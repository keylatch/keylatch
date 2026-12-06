//go:build unix

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	_ "github.com/keylatch/keylatch/internal/backend/file"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/keylatch/keylatch/internal/llmcontext"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
)

// stubBackend is a vault that counts what is done to it.
type stubBackend struct {
	backend.Backend
	gets   atomic.Int32
	mu     sync.Mutex
	closed bool
	zeroed bool
	metaFn func(string) (vmeta.Meta, error)
}

func (b *stubBackend) Get(context.Context, string) ([]byte, backend.Meta, error) {
	b.gets.Add(1)
	return []byte("v"), backend.Meta{}, nil
}
func (b *stubBackend) List(context.Context, string) ([]backend.Entry, error) { return nil, nil }
func (b *stubBackend) GetMeta(_ context.Context, p string) (vmeta.Meta, error) {
	return b.metaFn(p)
}
func (b *stubBackend) Close() error { b.mu.Lock(); b.closed = true; b.mu.Unlock(); return nil }
func (b *stubBackend) ZeroKeyring() { b.mu.Lock(); b.zeroed = true; b.mu.Unlock() }
func (b *stubBackend) disposed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed && b.zeroed
}

func newStubBackend() *stubBackend {
	return &stubBackend{metaFn: func(string) (vmeta.Meta, error) { return vmeta.Meta{}, backend.ErrNotFound }}
}

// countingEmitter counts what is audited.
type countingEmitter struct {
	mu sync.Mutex
	n  int
}

func (e *countingEmitter) Emit(context.Context, audit.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.n++
	return nil
}

// clock is a time the test moves.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func noEnv(string) string { return "" }

type openFunc = func(context.Context, config.Config, llmcontext.Lookup) (backend.Backend, error)

// stub is a daemonStore over an open function the test supplies, for a file vault in a directory of its own.
type stub struct {
	*daemonStore
	cfg   *config.Config
	clk   *clock
	dir   string
	opens atomic.Int32
}

func newStub(t *testing.T, open openFunc) *stub {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{Backend: "file", DataDir: dir}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	st := &stub{cfg: cfg, clk: clk, dir: dir}
	ctx, cancel := context.WithCancel(context.Background())
	st.daemonStore = &daemonStore{
		env:  noEnv,
		load: func() config.Config { return *st.cfg },
		open: func(c context.Context, cf config.Config, e llmcontext.Lookup) (backend.Backend, error) {
			st.opens.Add(1)
			return open(c, cf, e)
		},
		now:        clk.now,
		retryAfter: openRetryAfter,
		ctx:        ctx,
		cancel:     cancel,
		pinnedCfg:  *cfg,
		pinned:     resolveVault(*cfg, noEnv),
	}
	t.Cleanup(st.close)
	return st
}

// opening returns an open function that hands out fresh stub backends and a function that lists them.
func opening() (openFunc, func() []*stubBackend) {
	var mu sync.Mutex
	var all []*stubBackend
	return func(context.Context, config.Config, llmcontext.Lookup) (backend.Backend, error) {
			b := newStubBackend()
			mu.Lock()
			all = append(all, b)
			mu.Unlock()
			return b, nil
		}, func() []*stubBackend {
			mu.Lock()
			defer mu.Unlock()
			return append([]*stubBackend(nil), all...)
		}
}

func TestDaemonStoreOpensOnceForManyReads(t *testing.T) {
	open, backends := opening()
	s := newStub(t, open)
	em := &countingEmitter{}
	ctx := audit.WithEmitter(context.Background(), em)

	if s.opens.Load() != 0 {
		t.Fatal("the vault was opened before the first read")
	}
	for range 5 {
		if _, _, err := s.Get(ctx, "default/ai/c/api_key"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.List(ctx, "default/"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ExpiresAt(ctx, "default/ai/c/api_key"); err != nil {
			t.Fatal(err)
		}
	}
	if got := backends(); s.opens.Load() != 1 || len(got) != 1 || got[0].gets.Load() != 5 {
		t.Fatalf("opens = %d; want one open serving every read", s.opens.Load())
	}
	if em.n != 0 {
		t.Fatalf("the source emitted %d audit events; the verb's own are the only ones", em.n)
	}
}

// Readers that arrive while the vault is opening share that open, and each waits with its own deadline.
func TestDaemonStoreSharesOneOpenAmongConcurrentReaders(t *testing.T) {
	release := make(chan struct{})
	open, _ := opening()
	s := newStub(t, func(c context.Context, cf config.Config, e llmcontext.Lookup) (backend.Backend, error) {
		<-release
		return open(c, cf, e)
	})

	const readers = 8
	errs := make(chan error, readers)
	for range readers {
		go func() {
			_, _, err := s.Get(context.Background(), "p")
			errs <- err
		}()
	}
	// A reader with a short deadline gives up without ending the open for the others.
	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := s.Get(short, "p"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the impatient reader got %v", err)
	}
	close(release)
	for range readers {
		if err := <-errs; err != nil {
			t.Fatalf("a reader failed: %v", err)
		}
	}
	if s.opens.Load() != 1 {
		t.Fatalf("%d opens for concurrent readers; want 1", s.opens.Load())
	}
}

func TestDaemonStoreRetriesAfterAFailedOpen(t *testing.T) {
	var failing atomic.Bool
	failing.Store(true)
	open, _ := opening()
	s := newStub(t, func(c context.Context, cf config.Config, e llmcontext.Lookup) (backend.Backend, error) {
		if failing.Load() {
			return nil, errors.New("the keychain dialog was cancelled")
		}
		return open(c, cf, e)
	})

	// The reads of one command follow a single failed open.
	for range 5 {
		if _, _, err := s.Get(context.Background(), "p"); err == nil {
			t.Fatal("a failed open was served")
		}
	}
	if s.opens.Load() != 1 {
		t.Fatalf("%d attempts for five reads after a failure; want 1, so the dialog is not shown again for each read", s.opens.Load())
	}
	// A later command asks again.
	s.clk.advance(openRetryAfter)
	if _, _, err := s.Get(context.Background(), "p"); err == nil || s.opens.Load() != 2 {
		t.Fatalf("the next command did not open the vault again: attempts=%d err=%v", s.opens.Load(), err)
	}
	failing.Store(false)
	s.clk.advance(openRetryAfter)
	if _, _, err := s.Get(context.Background(), "p"); err != nil {
		t.Fatalf("the open did not succeed once it could: %v", err)
	}
}

// An error that only says a context ended is about the caller, not the vault: it is never kept.
func TestDaemonStoreNeverKeepsAContextError(t *testing.T) {
	for _, ctxErr := range []error{context.Canceled, context.DeadlineExceeded} {
		var calls atomic.Int32
		open, _ := opening()
		s := newStub(t, func(c context.Context, cf config.Config, e llmcontext.Lookup) (backend.Backend, error) {
			if calls.Add(1) == 1 {
				return nil, errors.Join(errors.New("keychain"), ctxErr)
			}
			return open(c, cf, e)
		})
		if _, _, err := s.Get(context.Background(), "p"); !errors.Is(err, ctxErr) {
			t.Fatalf("first read: %v", err)
		}
		// The very next read, with no time passing, opens the vault again.
		if _, _, err := s.Get(context.Background(), "p"); err != nil {
			t.Fatalf("%v poisoned the next reader: %v", ctxErr, err)
		}
	}
}

// The open belongs to the daemon, not to the request that started it: a caller that gives up does not
// cancel it, and the vault is there for the next one.
func TestDaemonStoreOpensUnderTheDaemonContext(t *testing.T) {
	var seen context.Context
	open, _ := opening()
	s := newStub(t, func(c context.Context, cf config.Config, e llmcontext.Lookup) (backend.Backend, error) {
		seen = c
		time.Sleep(100 * time.Millisecond)
		return open(c, cf, e)
	})
	short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := s.Get(short, "p"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if _, _, err := s.Get(context.Background(), "p"); err != nil {
		t.Fatalf("the abandoned open was lost: %v", err)
	}
	if seen == short || seen.Err() != nil || s.opens.Load() != 1 {
		t.Fatalf("the open ran under the request's context (opens=%d)", s.opens.Load())
	}
}

// Stopping the daemon does not wait for a password dialog that is still open, and what the open returns
// afterwards is wiped.
func TestDaemonStoreCloseDoesNotWaitForADialog(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	late := newStubBackend()
	s := newStub(t, func(context.Context, config.Config, llmcontext.Lookup) (backend.Backend, error) {
		close(entered)
		<-release // a dialog that ignores cancellation
		return late, nil
	})
	reader := make(chan error, 1)
	go func() { _, _, err := s.Get(context.Background(), "p"); reader <- err }()
	<-entered

	done := make(chan struct{})
	go func() { s.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("close waited for the open dialog")
	}
	close(release)
	if err := <-reader; err == nil {
		t.Fatal("a read was served from a store that was stopping")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !late.disposed() {
		if time.Now().After(deadline) {
			t.Fatal("the vault that opened after close was left open")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, _, err := s.Get(context.Background(), "p"); err == nil {
		t.Fatal("a stopped store served a read")
	}
}

// A read in flight keeps its backend: a replaced vault is wiped only after its last reader.
func TestDaemonStoreRetiresAReplacedVaultAfterItsReaders(t *testing.T) {
	open, backends := opening()
	s := newStub(t, open)
	_, done, err := s.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(s.dir, "manifest.json"), "{}")
	_, done2, err := s.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	all := backends()
	if len(all) != 2 || all[0].disposed() {
		t.Fatalf("the old vault was wiped under a reader: %d backends", len(all))
	}
	done()
	if !all[0].disposed() {
		t.Fatal("the old vault outlived its last reader")
	}
	done2()
}

// touch writes path and gives it a modification time no earlier write had.
func touch(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Duration(len(body)+1) * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
}

func TestDaemonStoreReopensWhenTheVaultFilesChange(t *testing.T) {
	open, backends := opening()
	s := newStub(t, open)
	_, _, _ = s.Get(context.Background(), "p")
	_, _, _ = s.Get(context.Background(), "p")
	if s.opens.Load() != 1 {
		t.Fatalf("opens = %d before the vault changed", s.opens.Load())
	}
	touch(t, filepath.Join(s.dir, "manifest.json"), `{"default/a":{}}`)
	_, _, _ = s.Get(context.Background(), "p")
	if s.opens.Load() != 2 || !backends()[0].disposed() {
		t.Fatalf("opens = %d; want the vault opened again and the old one wiped", s.opens.Load())
	}
}

// The vault the daemon started with is the vault it serves: a configuration that names another is refused.
func TestDaemonStoreRefusesAChangedVaultInsteadOfSwitching(t *testing.T) {
	open, _ := opening()
	s := newStub(t, open)
	if _, _, err := s.Get(context.Background(), "p"); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*config.Config){
		"another backend":    func(c *config.Config) { c.Backend = "op" },
		"another vault path": func(c *config.Config) { c.DataDir = t.TempDir() },
		"no backend at all":  func(c *config.Config) { c.Backend = "" },
	} {
		cfg := *s.cfg
		change(&cfg)
		s.cfg = &cfg
		_, _, err := s.Get(context.Background(), "p")
		if !errors.Is(err, errVaultChanged) || !strings.Contains(err.Error(), "restart keylatchd") {
			t.Errorf("%s: got %v, want a refusal that says to restart keylatchd", name, err)
		}
		if _, err := s.List(context.Background(), ""); !errors.Is(err, errVaultChanged) {
			t.Errorf("%s: list got %v", name, err)
		}
		if _, err := s.ExpiresAt(context.Background(), "p"); !errors.Is(err, errVaultChanged) {
			t.Errorf("%s: expiry got %v", name, err)
		}
	}
	if s.opens.Load() != 1 {
		t.Fatalf("opens = %d; a changed configuration opened another vault", s.opens.Load())
	}
	if s.BackendName() != "file" {
		t.Fatalf("BackendName = %q; it is fixed at start", s.BackendName())
	}
	// Putting the configuration back serves the same vault again.
	s.cfg = &config.Config{Backend: "file", DataDir: s.dir}
	if _, _, err := s.Get(context.Background(), "p"); err != nil {
		t.Fatalf("the original configuration is refused: %v", err)
	}
}

func TestDaemonStoreExpiresAt(t *testing.T) {
	open, backends := opening()
	s := newStub(t, open)
	ctx := context.Background()

	// No record of an expiry is not an error.
	if at, err := s.ExpiresAt(ctx, "p"); at != nil || err != nil {
		t.Fatalf("missing meta: %v %v", at, err)
	}
	b := backends()[0]
	when := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	b.metaFn = func(string) (vmeta.Meta, error) { return vmeta.Meta{ExpiresAt: &when}, nil }
	if at, err := s.ExpiresAt(ctx, "p"); err != nil || at == nil || !at.Equal(when) {
		t.Fatalf("expiry: %v %v", at, err)
	}
	b.metaFn = func(string) (vmeta.Meta, error) { return vmeta.Meta{}, backend.ErrNotSupported }
	if at, err := s.ExpiresAt(ctx, "p"); at != nil || err != nil {
		t.Fatalf("unsupported meta: %v %v", at, err)
	}
	boom := errors.New("disk")
	b.metaFn = func(string) (vmeta.Meta, error) { return vmeta.Meta{}, boom }
	if _, err := s.ExpiresAt(ctx, "p"); !errors.Is(err, boom) {
		t.Fatalf("a read failure was hidden: %v", err)
	}
}

func TestDaemonStoreNamesTheBackendWithoutOpeningIt(t *testing.T) {
	open, _ := opening()
	s := newStub(t, open)
	if got := s.BackendName(); got != "file" {
		t.Fatalf("BackendName = %q", got)
	}
	if s.opens.Load() != 0 {
		t.Fatal("naming the backend opened the vault")
	}
	// From the environment when the configuration names none, as the dispatcher does.
	env := func(k string) string {
		if k == "KEYLATCH_BACKEND" {
			return "file"
		}
		return ""
	}
	if got := resolveVault(config.Config{}, env).backend; got != "file" {
		t.Fatalf("backend from the environment = %q", got)
	}
}

// fileVault is a real file vault wrapped under an operator-supplied identity file, for the tests that
// need another process's view of the same files. It returns the function that opens another backend.
func fileVault(t *testing.T) func() backend.Backend {
	t.Helper()
	dir := t.TempDir()
	identity := filepath.Join(dir, "operator-identity")
	if err := os.WriteFile(identity, []byte("test-identity-qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"), 0o600); err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, 32)
	for i := range salt {
		salt[i] = byte(i + 11)
	}
	k, err := kek.AgeIdentityKEKFromPath(identity, salt)
	if err != nil {
		t.Fatal(err)
	}
	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = byte(200 - i)
	}
	wrapped, err := k.Wrap(dek)
	if err != nil {
		t.Fatal(err)
	}
	kr := filepath.Join(dir, "keyring.json")
	blob, err := json.Marshal(keyring.KeyringFile{
		SchemaVersion: keyring.SchemaVersion, Algorithm: envelope.XChaCha20Poly1305, ActiveTerm: 1, KEKType: "age-env", Salt: salt,
		Terms: []keyring.TermRecord{{Term: 1, Status: keyring.TermActive, WrappedDEK: wrapped, CreatedAt: time.Now().UTC().Format(time.RFC3339), KEKType: "age-env"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kr, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYLATCH_AGE_IDENTITY", identity)
	t.Setenv("KEYLATCH_KEYRING_PATH", kr)
	t.Setenv("KEYLATCH_KEYRING_IDENTITY_PATH", filepath.Join(dir, "identity"))
	t.Setenv("KEYLATCH_VAULT_PATH", filepath.Join(dir, "vault"))
	t.Setenv("KEYLATCH_BACKEND", "file")
	t.Setenv(backend.AllowUnsupportedEnv, "file")
	return func() backend.Backend {
		b, err := dispatch.Open(context.Background(), config.Config{}, llmcontext.DefaultLookup)
		if err != nil {
			t.Fatalf("open the vault: %v", err)
		}
		return b
	}
}

// A write made by another process, as `connection add`, `connection remove` and `secret add` are, reaches
// the daemon's readers: the backend it holds is replaced when the vault's files change.
func TestDaemonStoreSeesWritesOfAnotherProcess(t *testing.T) {
	openOther := fileVault(t)
	ctx := context.Background()
	store := newDaemonStore(llmcontext.DefaultLookup)
	t.Cleanup(store.close)

	list := func() []string {
		t.Helper()
		es, err := store.List(ctx, "default/")
		if err != nil {
			t.Fatalf("list through the daemon: %v", err)
		}
		var out []string
		for _, e := range es {
			out = append(out, e.Path)
		}
		return out
	}
	if got := list(); len(got) != 0 {
		t.Fatalf("a new vault lists %v", got)
	}

	other := openOther()
	defer other.Close()
	set := func(path, value string) {
		t.Helper()
		if err := other.Set(ctx, path, []byte(value), backend.Meta{}); err != nil {
			t.Fatal(err)
		}
	}
	// An add.
	set("default/ai/demo/api_key", "first")
	if got := list(); len(got) != 1 || got[0] != "default/ai/demo/api_key" {
		t.Fatalf("after an add the daemon lists %v", got)
	}
	if v, _, err := store.Get(ctx, "default/ai/demo/api_key"); err != nil || string(v) != "first" {
		t.Fatalf("get after an add: %q %v", v, err)
	}
	// An update of a value.
	set("default/ai/demo/api_key", "second")
	if v, _, err := store.Get(ctx, "default/ai/demo/api_key"); err != nil || string(v) != "second" {
		t.Fatalf("get after an update: %q %v", v, err)
	}
	// Another add, then a remove.
	set("default/ai/other/api_key", "x")
	if got := list(); len(got) != 2 {
		t.Fatalf("after a second add the daemon lists %v", got)
	}
	if err := other.Delete(ctx, "default/ai/demo/api_key"); err != nil {
		t.Fatal(err)
	}
	if got := list(); len(got) != 1 || got[0] != "default/ai/other/api_key" {
		t.Fatalf("after a remove the daemon lists %v", got)
	}
	if _, _, err := store.Get(ctx, "default/ai/demo/api_key"); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("get after a remove: %v", err)
	}
}
