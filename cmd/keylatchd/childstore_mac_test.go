//go:build unix && keylatch_testhooks

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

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
)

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
	// Count the daemon's own opens of the vault, apart from the identity kek holds for the process.
	var opens atomic.Int32
	inner := store.open
	store.open = func(ctx context.Context, cfg config.Config, env llmcontext.Lookup) (backend.Backend, error) {
		opens.Add(1)
		return inner(ctx, cfg, env)
	}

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
	if opens.Load() != 1 {
		t.Fatalf("the daemon opened the vault %d times for six served commands; want 1", opens.Load())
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
