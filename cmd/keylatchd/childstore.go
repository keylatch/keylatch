package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// daemonStore answers the store reads of the verbs the daemon runs, from the
// daemon's own copy of the vault. The verbs read through a descriptor and never
// get the vault identity or the key derived from it, so the keychain password
// is asked in this process once, not in each verb's.
//
// The vault is opened on the first read, not at start. A failed open (a
// cancelled password dialog, a locked keychain) is answered to the reads that
// follow it at once, for a few seconds, so one command that reads many times does
// not show the dialog again for each read; after that the next read opens the
// vault again. It is opened again when the vault configuration or the keyring
// file changes. Reads go to the backend itself, never through vault.Get, so the
// verb's own audit events are the only ones: this source records none.
type daemonStore struct {
	env  llmcontext.Lookup
	load func() config.Config
	open func(ctx context.Context, cfg config.Config, env llmcontext.Lookup) (backend.Backend, error)

	// now and retryAfter time the answer given to reads that follow a failed open.
	now        func() time.Time
	retryAfter time.Duration

	mu          sync.Mutex
	b           backend.Backend
	fingerprint string
	failure     error
	failedFP    string
	failedAt    time.Time
}

// openRetryAfter is how long a failed open is answered to later reads before the
// vault is opened again.
const openRetryAfter = 5 * time.Second

func newDaemonStore(env llmcontext.Lookup) *daemonStore {
	return &daemonStore{env: env, load: func() config.Config { return loadConfig(env) }, open: dispatch.Open, now: time.Now, retryAfter: openRetryAfter}
}

// BackendName is the backend the verbs' store reads, named without opening it.
func (s *daemonStore) BackendName() string {
	name := s.load().Backend
	if name == "" {
		name = s.env("KEYLATCH_BACKEND")
	}
	if canonical, ok := backend.CanonicalName(name); ok {
		return canonical
	}
	return name
}

// vault returns the open backend, opening it first when there is none or the
// configuration has changed. The caller holds s.mu.
func (s *daemonStore) vault(ctx context.Context) (backend.Backend, error) {
	cfg := s.load()
	fp := vaultFingerprint(cfg, s.env)
	if s.b != nil && fp == s.fingerprint {
		return s.b, nil
	}
	s.release()
	if s.failure != nil && fp == s.failedFP && s.now().Sub(s.failedAt) < s.retryAfter {
		return nil, s.failure
	}
	b, err := s.open(ctx, cfg, s.env)
	if err != nil {
		s.failure, s.failedFP, s.failedAt = err, fp, s.now()
		return nil, err
	}
	s.b, s.fingerprint, s.failure = b, fp, nil
	return b, nil
}

// release closes the backend and wipes the keys it holds.
func (s *daemonStore) release() {
	if s.b == nil {
		return
	}
	if z, ok := s.b.(interface{ ZeroKeyring() }); ok {
		z.ZeroKeyring()
	}
	_ = s.b.Close()
	s.b, s.fingerprint = nil, ""
}

func (s *daemonStore) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.vault(ctx)
	if err != nil {
		return nil, backend.Meta{}, err
	}
	return b.Get(ctx, path)
}

func (s *daemonStore) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.vault(ctx)
	if err != nil {
		return nil, err
	}
	return b.List(ctx, prefix)
}

// ExpiresAt is when the secret at path expires; nil when none was recorded.
func (s *daemonStore) ExpiresAt(ctx context.Context, path string) (*time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.vault(ctx)
	if err != nil {
		return nil, err
	}
	m, err := b.GetMeta(ctx, path)
	if errors.Is(err, backend.ErrNotFound) || errors.Is(err, backend.ErrNotSupported) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m.ExpiresAt, nil
}

// close releases the vault when the daemon stops.
func (s *daemonStore) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.release()
}

// vaultFingerprint changes whenever the vault the configuration names, or the
// keyring it is opened with, does.
func vaultFingerprint(cfg config.Config, env llmcontext.Lookup) string {
	h := sha256.New()
	blob, _ := json.Marshal(cfg)
	_, _ = h.Write(blob)
	for _, name := range []string{
		"KEYLATCH_BACKEND", "KEYLATCH_VAULT_PATH", "KEYLATCH_DATA_DIR",
		"KEYLATCH_KEYRING_PATH", "KEYLATCH_KEYRING_DIR", "KEYLATCH_AGE_IDENTITY",
	} {
		fmt.Fprintf(h, "%s=%s\x00", name, env(name))
	}
	kr := paths.ResolveKeyringPath(env)
	if info, err := os.Stat(kr); err == nil {
		fmt.Fprintf(h, "%s\x00%d\x00%d", kr, info.Size(), info.ModTime().UnixNano())
	} else {
		fmt.Fprintf(h, "%s\x00missing", kr)
	}
	return hex.EncodeToString(h.Sum(nil))
}
