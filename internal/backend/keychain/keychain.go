// Package keychain keeps each secret as one item in the operating system's
// credential store: the macOS login keychain, the Secret Service on Linux and
// BSD, or Windows Credential Manager.
package keychain

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/vault/meta"
)

// legacyDBDoc is the page that explains how to move secrets out of the keychain database older releases created.
const legacyDBDoc = "docs/backends/moving-off-file.md#legacy-macos-keychain-database"

// Options configures a KeychainBackend.
type Options struct {
	// Store is the OS credential store; nil opens the platform default.
	Store oskeystore.Store
	// LegacyDBPath is where older releases kept their keychain database; empty means DefaultDBPath.
	LegacyDBPath string
}

// LegacyDBError reports that the keychain database older releases created still exists.
type LegacyDBError struct{ Path string }

func (e *LegacyDBError) Error() string {
	return fmt.Sprintf("the keychain vault now keeps each secret as its own OS keychain item and does not read the keychain database older releases created at %s; see %s", e.Path, legacyDBDoc)
}

func (e *LegacyDBError) Is(target error) bool { return target == backend.ErrUnavailable }

// KeychainBackend implements backend.Backend over an oskeystore.Store.
type KeychainBackend struct {
	store oskeystore.Store
}

// Open refuses while the legacy database exists, then binds the store.
func Open(opts Options) (*KeychainBackend, error) {
	if err := CheckLegacyDB(opts.LegacyDBPath); err != nil {
		return nil, err
	}
	store := opts.Store
	if store == nil {
		var err error
		if store, err = openOSKeystore(); err != nil {
			return nil, fmt.Errorf("%w: %w", backend.ErrUnavailable, err)
		}
	}
	return &KeychainBackend{store: store}, nil
}

// CheckLegacyDB returns a *LegacyDBError when the database older releases created exists at path (empty: the default).
func CheckLegacyDB(path string) error {
	if path == "" {
		var err error
		if path, err = DefaultDBPath(); err != nil {
			return err
		}
	}
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return &LegacyDBError{Path: path}
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return fmt.Errorf("cannot tell whether the old keychain database exists at %s: %w", path, err)
}

func (k *KeychainBackend) Name() string { return "keychain" }

func (k *KeychainBackend) Capabilities() []backend.Capability {
	return []backend.Capability{backend.CapList}
}

func (k *KeychainBackend) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	v, err := k.store.Get(ctx, oskeystore.ServiceSecret, path)
	if err != nil {
		return nil, backend.Meta{}, k.wrap("get", path, err)
	}
	return v, backend.Meta{Path: path, Backend: "keychain", Version: 1}, nil
}

func (k *KeychainBackend) Set(ctx context.Context, path string, value []byte, _ backend.Meta) error {
	return k.wrap("set", path, k.store.Set(ctx, oskeystore.ServiceSecret, path, value))
}

func (k *KeychainBackend) Delete(ctx context.Context, path string) error {
	return k.wrap("delete", path, k.store.Delete(ctx, oskeystore.ServiceSecret, path))
}

// List reads item names only, never a value.
func (k *KeychainBackend) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	accounts, err := k.store.List(ctx, oskeystore.ServiceSecret)
	if err != nil {
		return nil, k.wrap("list", "", err)
	}
	var entries []backend.Entry
	for _, a := range accounts {
		if strings.HasPrefix(a, prefix) {
			entries = append(entries, backend.Entry{Meta: backend.Meta{Path: a, Backend: "keychain", Version: 1}, Exists: true})
		}
	}
	return entries, nil
}

// wrap maps store errors to the backend's sentinels; the message names the path, never a value.
func (k *KeychainBackend) wrap(op, path string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, oskeystore.ErrNotFound):
		return backend.ErrNotFound
	case errors.Is(err, oskeystore.ErrDenied):
		return fmt.Errorf("%w: the OS keychain needs approval for %s: %s", backend.ErrACLMismatch, path, oskeystore.ApprovalAdvice(runtime.GOOS))
	case errors.Is(err, oskeystore.ErrTooLarge):
		return fmt.Errorf("keychain %s %s: the value is larger than this OS keychain holds (Windows Credential Manager stores up to 2560 bytes)", op, path)
	case errors.Is(err, oskeystore.ErrUnavailable):
		return fmt.Errorf("%w: %w", backend.ErrUnavailable, err)
	}
	return fmt.Errorf("keychain %s %s: %w", op, path, err)
}

func (k *KeychainBackend) GetMeta(_ context.Context, _ string) (meta.Meta, error) {
	return meta.Meta{}, backend.ErrNotSupported
}

func (k *KeychainBackend) SetMeta(_ context.Context, _ string, _ meta.Meta) error {
	return backend.ErrNotSupported
}

func (k *KeychainBackend) ListMeta(_ context.Context, _ string) ([]meta.Meta, error) {
	return nil, backend.ErrNotSupported
}

func (k *KeychainBackend) GetVersioned(_ context.Context, _ string, _ int) ([]byte, error) {
	return nil, backend.ErrNotSupported
}

func (k *KeychainBackend) SetVersioned(_ context.Context, _ string, _ int, _ []byte) error {
	return backend.ErrNotSupported
}

func (k *KeychainBackend) DeleteVersioned(_ context.Context, _ string, _ int) error {
	return backend.ErrNotSupported
}

func (k *KeychainBackend) ID() string { return "keychain:" + k.store.Name() }

func (k *KeychainBackend) Close() error { return nil }
