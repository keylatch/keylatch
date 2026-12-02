package keychain

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backendtest"
	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
	"github.com/keylatch/keylatch/internal/vault/meta"
)

func open(t *testing.T, f *oskeystoretest.Fake) *KeychainBackend {
	t.Helper()
	b, err := Open(Options{Store: f, LegacyDBPath: filepath.Join(t.TempDir(), "none.keychain-db")})
	require.NoError(t, err)
	return b
}

func TestCompliance(t *testing.T) {
	backendtest.RunBackendComplianceTests(t, func() backend.Backend { return open(t, oskeystoretest.NewFake()) })
}

func TestSetStoresOneItemPerPath(t *testing.T) {
	f := oskeystoretest.NewFake()
	b := open(t, f)
	ctx := context.Background()
	require.NoError(t, b.Set(ctx, "default/ai/key", []byte("v"), backend.Meta{}))

	accounts, err := f.List(ctx, oskeystore.ServiceSecret)
	require.NoError(t, err)
	assert.Equal(t, []string{"default/ai/key"}, accounts)
}

func TestGetReadsExactlyOneValueAndListNone(t *testing.T) {
	f := oskeystoretest.NewFake()
	b := open(t, f)
	ctx := context.Background()
	for _, p := range []string{"a/one", "a/two", "b/three"} {
		require.NoError(t, b.Set(ctx, p, []byte("v-"+p), backend.Meta{}))
	}
	entries, err := b.List(ctx, "a/")
	require.NoError(t, err)
	require.Len(t, entries, 2)
	assert.Equal(t, "a/one", entries[0].Path)
	assert.Equal(t, "keychain", entries[0].Backend)
	assert.Zero(t, f.ValueReads(), "List must not read values")

	v, m, err := b.Get(ctx, "b/three")
	require.NoError(t, err)
	assert.Equal(t, "v-b/three", string(v))
	assert.Equal(t, "b/three", m.Path)
	assert.Equal(t, 1, f.ValueReads())
}

func TestErrorMapping(t *testing.T) {
	ctx := context.Background()
	f := oskeystoretest.NewFake()
	b := open(t, f)

	_, _, err := b.Get(ctx, "missing")
	assert.ErrorIs(t, err, backend.ErrNotFound)
	assert.ErrorIs(t, b.Delete(ctx, "missing"), backend.ErrNotFound)

	require.NoError(t, b.Set(ctx, "p", []byte("v"), backend.Meta{}))
	f.Foreign(oskeystore.Item{Service: oskeystore.ServiceSecret, Account: "p"})
	_, _, err = b.Get(ctx, "p")
	require.ErrorIs(t, err, backend.ErrACLMismatch)
	assert.Contains(t, err.Error(), oskeystore.ApprovalAdvice(runtime.GOOS))

	f.FailNext("list", &oskeystore.UnavailableError{Reason: "no session bus"})
	_, err = b.List(ctx, "")
	require.ErrorIs(t, err, backend.ErrUnavailable)
	assert.Contains(t, err.Error(), "no session bus")

	f.FailNext("set", errors.New("boom"))
	err = b.Set(ctx, "q", []byte("secret-value"), backend.Meta{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "keychain set q")
	assert.NotContains(t, err.Error(), "secret-value")
}

func TestTooLargeValueIsAClearError(t *testing.T) {
	f := oskeystoretest.NewFake()
	f.MaxValue = 2560
	b := open(t, f)
	err := b.Set(context.Background(), "big", make([]byte, 2561), backend.Meta{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "2560 bytes")
	assert.NoError(t, b.Set(context.Background(), "ok", make([]byte, 2560), backend.Meta{}))
}

func TestOpenRefusesTheLegacyDatabase(t *testing.T) {
	db := filepath.Join(t.TempDir(), "keylatch.keychain-db")
	require.NoError(t, os.WriteFile(db, []byte("x"), 0o600))

	_, err := Open(Options{Store: oskeystoretest.NewFake(), LegacyDBPath: db})
	require.ErrorIs(t, err, backend.ErrUnavailable)
	var legacy *LegacyDBError
	require.ErrorAs(t, err, &legacy)
	assert.Equal(t, db, legacy.Path)
	assert.Contains(t, err.Error(), db)
	assert.Contains(t, err.Error(), "docs/backends/moving-off-file.md#legacy-macos-keychain-database")
}

func TestOpenWithoutAStoreUsesTheDefault(t *testing.T) {
	legacy := filepath.Join(t.TempDir(), "none")
	old := openOSKeystore
	t.Cleanup(func() { openOSKeystore = old })

	openOSKeystore = func() (oskeystore.Store, error) {
		return nil, &oskeystore.UnavailableError{Reason: "no D-Bus session bus"}
	}
	_, err := Open(Options{LegacyDBPath: legacy})
	require.ErrorIs(t, err, backend.ErrUnavailable)
	assert.Contains(t, err.Error(), "no D-Bus session bus")

	openOSKeystore = func() (oskeystore.Store, error) { return oskeystoretest.NewFake(), nil }
	b, err := Open(Options{LegacyDBPath: legacy})
	require.NoError(t, err)
	assert.Equal(t, "keychain:fake", b.ID())
	assert.Equal(t, "keychain", b.Name())
	assert.Equal(t, []backend.Capability{backend.CapList}, b.Capabilities())
	assert.NoError(t, b.Close())
}

func TestFactorySettings(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	old := openOSKeystore
	t.Cleanup(func() { openOSKeystore = old })
	openOSKeystore = func() (oskeystore.Store, error) { return oskeystoretest.NewFake(), nil }

	factory, ok := backend.Default.Get("keychain")
	require.True(t, ok, "keychain registers itself")
	ctx := context.Background()

	b, err := factory(ctx, backend.BackendConfig{Name: "keychain", Settings: map[string]any{
		"keychain_path": filepath.Join(home, "absent.keychain-db"), "lock_path": "/x", "security_bin": "/usr/bin/security",
		"env": func(string) string { return "" },
	}})
	require.NoError(t, err)
	require.NoError(t, b.Close())

	_, err = factory(ctx, backend.BackendConfig{Name: "keychain", Settings: map[string]any{"bogus": "1"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown setting "bogus"`)

	existing := filepath.Join(home, "old.keychain-db")
	require.NoError(t, os.WriteFile(existing, nil, 0o600))
	_, err = factory(ctx, backend.BackendConfig{Name: "keychain", Settings: map[string]any{"keychain_path": existing}})
	var legacy *LegacyDBError
	require.ErrorAs(t, err, &legacy)

	require.NoError(t, os.Remove(existing))
	def, err := DefaultDBPath()
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(def, home))
	require.NoError(t, os.MkdirAll(filepath.Dir(def), 0o700))
	require.NoError(t, os.WriteFile(def, nil, 0o600))
	_, err = factory(ctx, backend.BackendConfig{Name: "keychain"})
	require.ErrorAs(t, err, &legacy)
}

func TestVersionedMethodsAreUnsupported(t *testing.T) {
	b := open(t, oskeystoretest.NewFake())
	ctx := context.Background()
	_, err := b.GetMeta(ctx, "p")
	assert.ErrorIs(t, err, backend.ErrNotSupported)
	assert.ErrorIs(t, b.SetMeta(ctx, "p", meta.Meta{}), backend.ErrNotSupported)
	_, err = b.ListMeta(ctx, "")
	assert.ErrorIs(t, err, backend.ErrNotSupported)
	_, err = b.GetVersioned(ctx, "p", 1)
	assert.ErrorIs(t, err, backend.ErrNotSupported)
	assert.ErrorIs(t, b.SetVersioned(ctx, "p", 1, nil), backend.ErrNotSupported)
	assert.ErrorIs(t, b.DeleteVersioned(ctx, "p", 1), backend.ErrNotSupported)
}

func TestCheckLegacyDBOnlyAbsentMeansNone(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, CheckLegacyDB(filepath.Join(dir, "none.keychain-db")))

	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	// A NUL byte makes Stat fail with EINVAL on every OS; a path under a file reads as not-found on Windows.
	err := CheckLegacyDB(filepath.Join(dir, "bad\x00name"))
	require.Error(t, err)
	var legacy *LegacyDBError
	assert.False(t, errors.As(err, &legacy))
	assert.Contains(t, err.Error(), "cannot tell whether the old keychain database exists")

	require.ErrorAs(t, CheckLegacyDB(file), &legacy)
}
