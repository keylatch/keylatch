//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/childstore"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	_ "github.com/keylatch/keylatch/internal/backend/file"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
)

// stubBackend is a vault that counts what is done to it.
type stubBackend struct {
	backend.Backend
	id     int
	gets   int
	closed bool
	zeroed bool
	metaFn func(string) (vmeta.Meta, error)
}

func (b *stubBackend) Get(context.Context, string) ([]byte, backend.Meta, error) {
	b.gets++
	return []byte("v"), backend.Meta{}, nil
}
func (b *stubBackend) List(context.Context, string) ([]backend.Entry, error) { return nil, nil }
func (b *stubBackend) GetMeta(_ context.Context, p string) (vmeta.Meta, error) {
	return b.metaFn(p)
}
func (b *stubBackend) Close() error { b.closed = true; return nil }
func (b *stubBackend) ZeroKeyring() { b.zeroed = true }

// countingEmitter fails the test when anything is audited.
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
type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func stubStore(opens *[]*stubBackend, openErr *error, cfg *config.Config) *daemonStore {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	return &daemonStore{
		now:        c.now,
		retryAfter: openRetryAfter,
		env:        func(string) string { return "" },
		load:       func() config.Config { return *cfg },
		open: func(context.Context, config.Config, llmcontext.Lookup) (backend.Backend, error) {
			if *openErr != nil {
				return nil, *openErr
			}
			b := &stubBackend{id: len(*opens) + 1, metaFn: func(string) (vmeta.Meta, error) { return vmeta.Meta{}, backend.ErrNotFound }}
			*opens = append(*opens, b)
			return b, nil
		},
	}
}

func TestDaemonStoreOpensOnceForManyReads(t *testing.T) {
	var opens []*stubBackend
	var openErr error
	cfg := config.Config{Backend: "file"}
	s := stubStore(&opens, &openErr, &cfg)
	em := &countingEmitter{}
	ctx := audit.WithEmitter(context.Background(), em)

	if len(opens) != 0 {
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
	if len(opens) != 1 || opens[0].gets != 5 {
		t.Fatalf("opens = %d, gets = %d; want one open serving every read", len(opens), opens[0].gets)
	}
	if em.n != 0 {
		t.Fatalf("the source emitted %d audit events; the verb's own are the only ones", em.n)
	}
}

func TestDaemonStoreRetriesAfterAFailedOpen(t *testing.T) {
	var opens []*stubBackend
	openErr := errors.New("the keychain dialog was cancelled")
	cfg := config.Config{Backend: "file"}
	s := stubStore(&opens, &openErr, &cfg)

	attempts := 0
	inner := s.open
	s.open = func(ctx context.Context, cfg config.Config, env llmcontext.Lookup) (backend.Backend, error) {
		attempts++
		return inner(ctx, cfg, env)
	}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	s.now = clk.now

	// The reads of one command follow a single failed open.
	for range 5 {
		if _, _, err := s.Get(context.Background(), "p"); err == nil {
			t.Fatal("a failed open was served")
		}
	}
	if attempts != 1 {
		t.Fatalf("%d attempts for five reads after a failure; want 1, so the dialog is not shown again for each read", attempts)
	}
	// A later command asks again.
	clk.advance(openRetryAfter)
	if _, _, err := s.Get(context.Background(), "p"); err == nil || attempts != 2 {
		t.Fatalf("the next command did not open the vault again: attempts=%d err=%v", attempts, err)
	}
	openErr = nil
	clk.advance(openRetryAfter)
	if _, _, err := s.Get(context.Background(), "p"); err != nil {
		t.Fatalf("the open did not succeed once it could: %v", err)
	}
	if len(opens) != 1 {
		t.Fatalf("opens = %d", len(opens))
	}
}

func TestDaemonStoreReopensWhenTheConfigurationChanges(t *testing.T) {
	var opens []*stubBackend
	var openErr error
	cfg := config.Config{Backend: "file", DataDir: t.TempDir()}
	s := stubStore(&opens, &openErr, &cfg)
	if _, _, err := s.Get(context.Background(), "p"); err != nil {
		t.Fatal(err)
	}
	cfg.DataDir = t.TempDir()
	if _, _, err := s.Get(context.Background(), "p"); err != nil {
		t.Fatal(err)
	}
	if len(opens) != 2 || !opens[0].closed || !opens[0].zeroed || opens[1].closed {
		t.Fatalf("opens = %+v; want the old vault closed and wiped, the new one open", opens)
	}
	s.close()
	if !opens[1].closed || !opens[1].zeroed {
		t.Fatal("stopping the daemon left the vault open")
	}
}

func TestDaemonStoreReopensWhenTheKeyringChanges(t *testing.T) {
	kr := filepath.Join(t.TempDir(), "keyring.json")
	if err := os.WriteFile(kr, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	var opens []*stubBackend
	var openErr error
	cfg := config.Config{Backend: "file"}
	s := stubStore(&opens, &openErr, &cfg)
	s.env = func(k string) string {
		if k == "KEYLATCH_KEYRING_PATH" {
			return kr
		}
		return ""
	}
	_, _, _ = s.Get(context.Background(), "p")
	_, _, _ = s.Get(context.Background(), "p")
	if len(opens) != 1 {
		t.Fatalf("opens = %d before the keyring changed", len(opens))
	}
	if err := os.WriteFile(kr, []byte("rotated keyring"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _ = s.Get(context.Background(), "p")
	if len(opens) != 2 {
		t.Fatalf("opens = %d after the keyring changed", len(opens))
	}
}

func TestDaemonStoreExpiresAt(t *testing.T) {
	var opens []*stubBackend
	var openErr error
	cfg := config.Config{Backend: "file"}
	s := stubStore(&opens, &openErr, &cfg)
	ctx := context.Background()

	// No record of an expiry is not an error.
	if at, err := s.ExpiresAt(ctx, "p"); at != nil || err != nil {
		t.Fatalf("missing meta: %v %v", at, err)
	}
	when := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	opens[0].metaFn = func(string) (vmeta.Meta, error) { return vmeta.Meta{ExpiresAt: &when}, nil }
	if at, err := s.ExpiresAt(ctx, "p"); err != nil || at == nil || !at.Equal(when) {
		t.Fatalf("expiry: %v %v", at, err)
	}
	opens[0].metaFn = func(string) (vmeta.Meta, error) { return vmeta.Meta{}, backend.ErrNotSupported }
	if at, err := s.ExpiresAt(ctx, "p"); at != nil || err != nil {
		t.Fatalf("unsupported meta: %v %v", at, err)
	}
	boom := errors.New("disk")
	opens[0].metaFn = func(string) (vmeta.Meta, error) { return vmeta.Meta{}, boom }
	if _, err := s.ExpiresAt(ctx, "p"); !errors.Is(err, boom) {
		t.Fatalf("a read failure was hidden: %v", err)
	}
}

func TestDaemonStoreNamesTheBackendWithoutOpeningIt(t *testing.T) {
	var opens []*stubBackend
	var openErr error
	cfg := config.Config{Backend: "file"}
	s := stubStore(&opens, &openErr, &cfg)
	if got := s.BackendName(); got != "file" {
		t.Fatalf("BackendName = %q", got)
	}
	cfg.Backend = ""
	s.env = func(k string) string {
		if k == "KEYLATCH_BACKEND" {
			return "file"
		}
		return ""
	}
	if got := s.BackendName(); got != "file" {
		t.Fatalf("BackendName from the environment = %q", got)
	}
	if len(opens) != 0 {
		t.Fatal("naming the backend opened the vault")
	}
}

// macVault is a real file vault whose identity sits in a password-on-read keychain item of a fake macOS
// keychain. It returns the keychain's password-on-read view, which counts the dialogs.
func macVault(t *testing.T) *oskeystoretest.Fake {
	t.Helper()
	return macVaultWith(t, func(b backend.Backend) {
		if err := b.Set(context.Background(), "default/ai/demo/api_key", []byte("demo-secret-value"), backend.Meta{}); err != nil {
			t.Fatal(err)
		}
	})
}

// macVaultWith is macVault with the vault filled in by seed.
func macVaultWith(t *testing.T, seed func(backend.Backend)) *oskeystoretest.Fake {
	t.Helper()
	plain, protected := oskeystoretest.NewPair()
	restore := kek.SimulateMacKeychain(plain, protected)
	t.Cleanup(restore)

	dir := t.TempDir()
	krPath := filepath.Join(dir, "keyring.json")
	t.Setenv("KEYLATCH_KEYRING_PATH", krPath)
	t.Setenv("KEYLATCH_KEYRING_IDENTITY_PATH", filepath.Join(dir, "identity"))
	t.Setenv("KEYLATCH_VAULT_PATH", filepath.Join(dir, "vault"))
	t.Setenv("KEYLATCH_BACKEND", "file")
	t.Setenv(backend.AllowUnsupportedEnv, "file")
	t.Setenv("KEYLATCH_AGE_IDENTITY", "")

	vi := kek.VaultIdentity{Path: filepath.Join(dir, "identity"), Store: kek.DefaultIdentityStore()}
	if vi.Store == nil {
		t.Fatal("no simulated keychain")
	}
	if err := vi.Provision(false); err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, 32)
	for i := range salt {
		salt[i] = byte(i + 3)
	}
	k, err := vi.KEK(salt)
	if err != nil {
		t.Fatal(err)
	}
	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = byte(100 + i)
	}
	wrapped, err := k.Wrap(dek)
	if err != nil {
		t.Fatal(err)
	}
	kf := keyring.KeyringFile{
		SchemaVersion: keyring.SchemaVersion,
		Algorithm:     envelope.XChaCha20Poly1305,
		ActiveTerm:    1,
		KEKType:       "age-env",
		Salt:          salt,
		Terms: []keyring.TermRecord{{
			Term: 1, Status: keyring.TermActive, WrappedDEK: wrapped,
			CreatedAt: time.Now().UTC().Format(time.RFC3339), KEKType: "age-env",
		}},
	}
	blob, err := json.Marshal(kf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(krPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	// Put a connection in the vault, then forget the identity this process holds, as a new process does.
	cfg := config.Config{}
	b, err := dispatch.Open(context.Background(), cfg, llmcontext.DefaultLookup)
	if err != nil {
		t.Fatalf("open the fixture vault: %v", err)
	}
	seed(b)
	_ = b.Close()
	restore()
	kek.SimulateMacKeychain(plain, protected)
	return protected
}

// servedCommand is one verb the daemon runs: it gets its own store connection, reads, and ends.
func servedCommand(t *testing.T, src childstore.Source) (*childstore.Store, error) {
	t.Helper()
	conn, child, err := childstore.Pair()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go childstore.Serve(ctx, conn, src)
	// FromEnv takes the descriptor over and closes it; a spawned verb has its own copy, so give it one.
	fd, err := syscall.Dup(int(child.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Close() })
	st, ok, err := childstore.FromEnv(func(name string) string {
		switch name {
		case childstore.EnvFD:
			return fmt.Sprint(fd)
		case childstore.EnvName:
			// What the daemon puts in the verb's environment.
			if n, ok := src.(interface{ BackendName() string }); ok {
				return n.BackendName()
			}
		}
		return ""
	})
	if err != nil || !ok {
		t.Fatalf("FromEnv: %v %v", ok, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_, _, getErr := st.Get(ctx, "default/ai/demo/api_key")
	return st, getErr
}

// One keychain password dialog for the daemon's lifetime, however many commands it serves.
func TestOnePasswordPromptPerDaemonLifetime(t *testing.T) {
	protected := macVault(t)
	base := protected.Prompts()
	store := newDaemonStore(llmcontext.DefaultLookup)
	t.Cleanup(store.close)

	for i := range 6 {
		st, err := servedCommand(t, store)
		if err != nil {
			t.Fatalf("command %d: %v", i, err)
		}
		if _, err := st.List(context.Background(), "default/"); err != nil {
			t.Fatalf("command %d list: %v", i, err)
		}
		metas, err := st.ListMeta(context.Background(), "default/")
		if err != nil || len(metas) != 1 || metas[0].Backend != "file" {
			t.Fatalf("command %d metas: %+v %v", i, metas, err)
		}
	}
	if got := protected.Prompts() - base; got != 1 {
		t.Fatalf("%d keychain password dialogs for six served commands; want 1", got)
	}

	// Another read of the same vault in this process, as the placeholder runtime makes, asks nothing more.
	b, err := dispatch.Open(context.Background(), config.Config{}, llmcontext.DefaultLookup)
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	if got := protected.Prompts() - base; got != 1 {
		t.Fatalf("%d dialogs after a second open in the daemon; want 1", got)
	}
}

// A cancelled dialog is asked again by the next command, and only then is the identity held.
func TestACancelledPasswordPromptIsAskedAgain(t *testing.T) {
	protected := macVault(t)
	base := protected.Prompts()
	store := newDaemonStore(llmcontext.DefaultLookup)
	t.Cleanup(store.close)

	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	store.now = clk.now
	protected.DenyPrompts(true)
	if _, err := servedCommand(t, store); err == nil {
		t.Fatal("a cancelled dialog opened the vault")
	}
	clk.advance(openRetryAfter)
	if got := protected.Prompts() - base; got != 1 {
		t.Fatalf("%d dialogs for the cancelled command; want 1", got)
	}
	protected.DenyPrompts(false)
	for i := range 4 {
		if _, err := servedCommand(t, store); err != nil {
			t.Fatalf("command %d after the retry: %v", i, err)
		}
	}
	if got := protected.Prompts() - base; got != 2 {
		t.Fatalf("%d dialogs: want one cancelled and one answered", got)
	}
}

func TestServedBackendNameNeedsNoPrompt(t *testing.T) {
	protected := macVault(t)
	base := protected.Prompts()
	store := newDaemonStore(llmcontext.DefaultLookup)
	t.Cleanup(store.close)
	if store.BackendName() != "file" || protected.Prompts() != base {
		t.Fatalf("BackendName = %q, dialogs = %d", store.BackendName(), protected.Prompts()-base)
	}
}
