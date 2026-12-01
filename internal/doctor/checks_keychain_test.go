package doctor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

func useKeystore(t *testing.T, store oskeystore.Store, err error) {
	t.Helper()
	prev, prevApply, prevSelect := openOSKeystore, keychainItemsApply, probeNeedsSelection
	openOSKeystore = func() (oskeystore.Store, error) { return store, err }
	keychainItemsApply = func() bool { return true }
	probeNeedsSelection = func() bool { return false }
	t.Cleanup(func() { openOSKeystore, keychainItemsApply, probeNeedsSelection = prev, prevApply, prevSelect })
}

func TestCheckBackendKeychain_Reachable(t *testing.T) {
	_, env := mxDoctorEnv(t, nil)
	useKeystore(t, oskeystoretest.NewFake(), nil)
	st := checkBackendKeychain(env)(context.Background())
	assert.True(t, st.OK)
	assert.False(t, st.Warn)
	assert.Contains(t, st.Detail, "OS keychain reachable store=fake")
}

func TestCheckBackendKeychain_UnavailableWarnsOnlyWhenSelected(t *testing.T) {
	_, env := mxDoctorEnv(t, nil)
	useKeystore(t, nil, &oskeystore.UnavailableError{Reason: "no D-Bus session bus in this session"})

	st := checkBackendKeychain(env)(context.Background())
	assert.True(t, st.OK)
	assert.False(t, st.Warn, "an unselected backend that cannot run here is information")
	assert.Contains(t, st.Detail, "no D-Bus session bus in this session")

	mxWriteConfig(t, env, func(c *config.Config) { c.Backend = "keychain" })
	st = checkBackendKeychain(env)(context.Background())
	assert.True(t, st.OK)
	assert.True(t, st.Warn)
	assert.Equal(t, "no D-Bus session bus in this session", st.Detail)
	assert.NotEmpty(t, st.Fix)
}

func TestCheckBackendKeychain_SkipsTheProbeUnlessSelected(t *testing.T) {
	_, env := mxDoctorEnv(t, nil)
	useKeystore(t, nil, nil)
	probeNeedsSelection = func() bool { return true }
	opened := 0
	openOSKeystore = func() (oskeystore.Store, error) { opened++; return oskeystoretest.NewFake(), nil }

	st := checkBackendKeychain(env)(context.Background())
	assert.True(t, st.OK)
	assert.False(t, st.Warn)
	assert.Contains(t, st.Detail, "skipped")
	assert.Zero(t, opened, "the store must not be opened")

	mxWriteConfig(t, env, func(c *config.Config) { c.Backend = "keychain" })
	st = checkBackendKeychain(env)(context.Background())
	assert.Contains(t, st.Detail, "OS keychain reachable")
	assert.Equal(t, 1, opened)
}

func TestCheckBackendKeychain_ProbeFailureIsReported(t *testing.T) {
	_, env := mxDoctorEnv(t, nil)
	f := oskeystoretest.NewFake()
	f.FailNext("list", &oskeystore.UnavailableError{Reason: "the collection is locked"})
	useKeystore(t, f, nil)
	mxWriteConfig(t, env, func(c *config.Config) { c.Backend = "keychain" })

	st := checkBackendKeychain(env)(context.Background())
	assert.True(t, st.Warn)
	assert.Equal(t, "the collection is locked", st.Detail)
}

func TestCheckKeychainLegacyDB(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	st := checkKeychainLegacyDB()(context.Background())
	assert.False(t, st.Warn)

	db := filepath.Join(home, ".keylatch", "keylatch.keychain-db")
	require.NoError(t, os.MkdirAll(filepath.Dir(db), 0o700))
	require.NoError(t, os.WriteFile(db, nil, 0o600))
	st = checkKeychainLegacyDB()(context.Background())
	assert.True(t, st.OK)
	assert.True(t, st.Warn)
	assert.Contains(t, st.Detail, db)
	assert.Contains(t, st.Fix, "moving-off-file.md#legacy-macos-keychain-database")
}

func TestCheckKeychainItems(t *testing.T) {
	ctx := context.Background()
	set := func(t *testing.T, f *oskeystoretest.Fake, svc, acct string) {
		t.Helper()
		require.NoError(t, f.Set(ctx, svc, acct, []byte("v")))
	}

	t.Run("not applicable off macOS", func(t *testing.T) {
		useKeystore(t, oskeystoretest.NewFake(), nil)
		keychainItemsApply = func() bool { return false }
		st := checkKeychainItems()(ctx)
		assert.False(t, st.Warn)
		assert.Contains(t, st.Detail, "not applicable")
	})
	t.Run("clean", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		set(t, f, oskeystore.ServiceSecret, "a/b")
		useKeystore(t, f, nil)
		st := checkKeychainItems()(ctx)
		assert.False(t, st.Warn)
		assert.Zero(t, f.ValueReads(), "the check never reads a value")
	})
	t.Run("old items, staging copy and a foreign item", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		set(t, f, oskeystore.LegacyServiceVaultKEK, "vault-0123456789abcdef")
		set(t, f, oskeystore.LegacyServiceBackend, "op-sa")
		set(t, f, oskeystore.ReownService, "dev.keylatch.secret\nx")
		set(t, f, oskeystore.ServiceVaultIdentity, "vault-0123456789abcdef")
		f.Foreign(oskeystore.Item{Service: oskeystore.ServiceVaultIdentity, Account: "vault-0123456789abcdef"})
		useKeystore(t, f, nil)

		st := checkKeychainItems()(ctx)
		assert.True(t, st.OK)
		assert.True(t, st.Warn)
		assert.Contains(t, st.Detail, "under "+oskeystore.LegacyServiceVaultKEK)
		assert.Contains(t, st.Detail, "under "+oskeystore.LegacyServiceBackend)
		assert.Contains(t, st.Detail, "under "+oskeystore.ReownService)
		assert.Contains(t, st.Detail, "1 item(s) this build cannot read without a prompt")
		assert.Contains(t, st.Fix, "keylatch doctor --fix")
		assert.Zero(t, f.ValueReads())
	})
	t.Run("keychain unavailable or failing", func(t *testing.T) {
		useKeystore(t, nil, &oskeystore.UnavailableError{Reason: "no keychain here"})
		assert.Contains(t, checkKeychainItems()(ctx).Detail, "no keychain here")

		f := oskeystoretest.NewFake()
		f.FailNext("list", errors.New("boom"))
		useKeystore(t, f, nil)
		st := checkKeychainItems()(ctx)
		assert.False(t, st.Warn)
		assert.Contains(t, st.Detail, "cannot list the keychain: boom")
	})
}

func TestCheckBackendFile_WarnsWhenSelected(t *testing.T) {
	dir, env := mxDoctorEnv(t, nil)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "vault"), 0o700))

	st := checkBackendFile(env)(context.Background())
	assert.True(t, st.OK)
	assert.False(t, st.Warn)

	mxWriteConfig(t, env, func(c *config.Config) { c.Backend = "file" })
	st = checkBackendFile(env)(context.Background())
	assert.True(t, st.OK)
	assert.True(t, st.Warn)
	assert.Contains(t, st.Detail, "not recommended: keylatch holds the secrets")
	assert.Contains(t, st.Fix, "docs/backends/moving-off-file.md")
}
