package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// errVaultChanged is what reads get once the configuration names another vault
// than the one keylatchd started with. The daemon never swaps vaults silently.
var errVaultChanged = errors.New("the vault configuration changed after keylatchd started; restart keylatchd to use the new one")

// vaultRef names a vault: the backend and, for the file vault, where it lives.
type vaultRef struct {
	backend string
	dataDir string
	keyring string
}

// resolveVault reads the configuration and environment the way the backend
// dispatcher does, without opening anything.
func resolveVault(cfg config.Config, env llmcontext.Lookup) vaultRef {
	name := cfg.Backend
	if name == "" {
		name = env("KEYLATCH_BACKEND")
	}
	if canonical, ok := backend.CanonicalName(name); ok {
		name = canonical
	}
	ref := vaultRef{backend: name}
	if name != "file" {
		return ref
	}
	ref.dataDir = cfg.DataDir
	for _, k := range []string{"KEYLATCH_VAULT_PATH", "KEYLATCH_DATA_DIR"} {
		if ref.dataDir == "" {
			ref.dataDir = env(k)
		}
	}
	if ref.dataDir == "" {
		ref.dataDir = paths.Vault(env)
	}
	ref.keyring = env("KEYLATCH_KEYRING_PATH")
	if ref.keyring == "" {
		ref.keyring = paths.ResolveKeyringPath(env)
	}
	return ref
}

// daemonStore answers the store reads of the verbs the daemon runs, from the
// daemon's own copy of the vault. The verbs read through a descriptor and never
// get the vault identity or the key derived from it, so the keychain password is
// asked in this process once, not in each verb's.
//
// The backend, the vault path and the keyring path are fixed when the daemon
// starts, as the placeholder resolver fixes them; a configuration that later
// names another vault is refused with an error, not followed. The vault opens on
// the first read, under the daemon's own context and not under the request that
// happened to ask, and one open serves every reader that arrives while it runs.
// Each reader waits with its own deadline. A failed open (a cancelled password
// dialog, a locked keychain) is answered to the reads that follow it for a few
// seconds, so one command that reads many times does not show the dialog for
// each read; an error that only says a context ended is never kept. The open
// backend is replaced when the vault's own files change, which is how a write
// made by another process reaches the readers. Reads go to the backend itself,
// never through vault.Get, so the verb's own audit events are the only ones.
type daemonStore struct {
	env  llmcontext.Lookup
	load func() config.Config
	open func(ctx context.Context, cfg config.Config, env llmcontext.Lookup) (backend.Backend, error)

	// now and retryAfter time the answer given to reads that follow a failed open.
	now        func() time.Time
	retryAfter time.Duration

	// ctx lives as long as the daemon; close ends it.
	ctx    context.Context
	cancel context.CancelFunc

	pinnedCfg config.Config
	pinned    vaultRef

	mu       sync.Mutex
	cur      *vaultHandle
	flight   *openFlight
	failure  error
	failedFP string
	failedAt time.Time
	closed   bool
	warned   vaultRef
}

// vaultHandle is an open backend and the readers using it. It is closed and
// wiped once it is retired and the last reader is done.
type vaultHandle struct {
	b       backend.Backend
	fp      string
	refs    int
	retired bool
}

// openFlight is one open in progress.
type openFlight struct {
	done chan struct{}
	err  error
}

// openRetryAfter is how long a failed open is answered to later reads before the
// vault is opened again.
const openRetryAfter = 5 * time.Second

func newDaemonStore(env llmcontext.Lookup) *daemonStore {
	cfg := loadConfig(env)
	ctx, cancel := context.WithCancel(context.Background())
	return &daemonStore{
		env:        env,
		load:       func() config.Config { return loadConfig(env) },
		open:       dispatch.Open,
		now:        time.Now,
		retryAfter: openRetryAfter,
		ctx:        ctx,
		cancel:     cancel,
		pinnedCfg:  cfg,
		pinned:     resolveVault(cfg, env),
	}
}

// BackendName is the backend the verbs' store reads, as fixed at start.
func (s *daemonStore) BackendName() string { return s.pinned.backend }

// fingerprint changes when the files of the pinned vault change: its manifest,
// which every add, remove and update rewrites, its directory and its keyring.
func (s *daemonStore) fingerprint() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00", s.pinned.backend)
	if s.pinned.dataDir != "" {
		for _, p := range []string{filepath.Join(s.pinned.dataDir, "manifest.json"), s.pinned.dataDir, s.pinned.keyring} {
			if info, err := os.Stat(p); err == nil {
				fmt.Fprintf(h, "%s\x00%d\x00%d\x00", p, info.Size(), info.ModTime().UnixNano())
			} else {
				fmt.Fprintf(h, "%s\x00missing\x00", p)
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// checkPinned refuses reads once the configuration names another vault.
func (s *daemonStore) checkPinned() error {
	now := resolveVault(s.load(), s.env)
	if now == s.pinned {
		return nil
	}
	s.mu.Lock()
	first := s.warned != now
	s.warned = now
	s.mu.Unlock()
	if first {
		slog.Error("the vault configuration changed after keylatchd started; reads are refused until it is restarted",
			"started_with", s.pinned.backend, "now", now.backend)
	}
	return errVaultChanged
}

// acquire returns the open backend for a read, opening it first when needed,
// and the function that ends the read. ctx bounds only this caller's wait.
func (s *daemonStore) acquire(ctx context.Context) (backend.Backend, func(), error) {
	if err := s.checkPinned(); err != nil {
		return nil, nil, err
	}
	for {
		fp := s.fingerprint()
		s.mu.Lock()
		switch {
		case s.closed:
			s.mu.Unlock()
			return nil, nil, errors.New("keylatchd is stopping")
		case s.cur != nil && s.cur.fp == fp:
			h := s.cur
			h.refs++
			s.mu.Unlock()
			return h.b, func() { s.release(h) }, nil
		case s.failure != nil && s.failedFP == fp && s.now().Sub(s.failedAt) < s.retryAfter:
			err := s.failure
			s.mu.Unlock()
			return nil, nil, err
		}
		f := s.flight
		if f == nil {
			f = &openFlight{done: make(chan struct{})}
			s.flight = f
			go s.runOpen(f, fp)
		}
		s.mu.Unlock()

		select {
		case <-f.done:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
		if f.err != nil {
			return nil, nil, f.err
		}
	}
}

// runOpen opens the vault under the daemon's context and publishes the result.
func (s *daemonStore) runOpen(f *openFlight, fp string) {
	b, err := s.open(s.ctx, s.pinnedCfg, s.env)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flight = nil
	defer close(f.done)
	switch {
	case err != nil:
		f.err = err
		// An error that only says a context ended is not about the vault.
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			s.failure, s.failedFP, s.failedAt = err, fp, s.now()
		}
	case s.closed:
		f.err = errors.New("keylatchd is stopping")
		dispose(&vaultHandle{b: b})
	default:
		if old := s.cur; old != nil {
			old.retired = true
			if old.refs == 0 {
				dispose(old)
			}
		}
		s.cur, s.failure = &vaultHandle{b: b, fp: fp}, nil
	}
}

func (s *daemonStore) release(h *vaultHandle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h.refs--
	if h.retired && h.refs == 0 {
		dispose(h)
	}
}

// dispose closes the backend and wipes the keys it holds.
func dispose(h *vaultHandle) {
	if z, ok := h.b.(interface{ ZeroKeyring() }); ok {
		z.ZeroKeyring()
	}
	_ = h.b.Close()
}

func (s *daemonStore) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	b, done, err := s.acquire(ctx)
	if err != nil {
		return nil, backend.Meta{}, err
	}
	defer done()
	return b.Get(ctx, path)
}

func (s *daemonStore) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	b, done, err := s.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	return b.List(ctx, prefix)
}

// ExpiresAt is when the secret at path expires; nil when none was recorded.
func (s *daemonStore) ExpiresAt(ctx context.Context, path string) (*time.Time, error) {
	b, done, err := s.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	m, err := b.GetMeta(ctx, path)
	if errors.Is(err, backend.ErrNotFound) || errors.Is(err, backend.ErrNotSupported) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m.ExpiresAt, nil
}

// close stops the store. It never waits for a password dialog that is still
// open: the open is cancelled and abandoned, and whatever it returns is wiped.
func (s *daemonStore) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.cancel()
	if h := s.cur; h != nil {
		s.cur = nil
		h.retired = true
		if h.refs == 0 {
			dispose(h)
		}
	}
}
