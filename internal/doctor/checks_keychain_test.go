package doctor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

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
	assert.Contains(t, st.Fix, "os-keychain.md#legacy-macos-keychain-database")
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
		set(t, f, oskeystore.ServiceSecret, "other/item")
		f.Foreign(oskeystore.Item{Service: oskeystore.ServiceSecret, Account: "other/item"})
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

func TestCheckKeychainItemsLeavesTheVaultIdentityToItsOwnCheck(t *testing.T) {
	ctx := context.Background()
	f, prompt := oskeystoretest.NewPair()
	require.NoError(t, f.Set(ctx, oskeystore.ServiceVaultIdentity, "vault-0123456789abcdef", []byte("v")))
	require.NoError(t, prompt.Set(ctx, oskeystore.ServiceProtectedVaultIdentity, "vault-0123456789abcdef", []byte("v")))
	for _, svc := range []string{oskeystore.ServiceVaultIdentity, oskeystore.ServiceProtectedVaultIdentity} {
		f.Foreign(oskeystore.Item{Service: svc, Account: "vault-0123456789abcdef"})
	}
	useKeystore(t, f, nil)
	st := checkKeychainItems()(ctx)
	assert.False(t, st.Warn, "an identity item is never a candidate for re-creation through the plain store")
	assert.NotContains(t, keychainItemServices, oskeystore.ServiceVaultIdentity)
	assert.NotContains(t, keychainItemServices, oskeystore.ServiceProtectedVaultIdentity)
}

func TestCheckKeychainVaultIdentity(t *testing.T) {
	ctx := context.Background()
	const acct = "vault-0123456789abcdef"
	protectedItem := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: acct}
	use := func(t *testing.T, plain, protected oskeystore.Store) {
		t.Helper()
		useKeystore(t, plain, nil)
		prev := openPasswordPromptStore
		openPasswordPromptStore = func() (oskeystore.Store, error) { return protected, nil }
		t.Cleanup(func() { openPasswordPromptStore = prev })
	}
	set := func(t *testing.T, f *oskeystoretest.Fake, svc, account string) {
		t.Helper()
		require.NoError(t, f.Set(ctx, svc, account, []byte("v")))
	}

	t.Run("not applicable off macOS", func(t *testing.T) {
		use(t, oskeystoretest.NewFake(), oskeystoretest.NewPromptFake())
		keychainItemsApply = func() bool { return false }
		st := checkKeychainVaultIdentity()(ctx)
		assert.False(t, st.Warn)
		assert.Contains(t, st.Detail, "not applicable")
	})
	t.Run("no identity", func(t *testing.T) {
		use(t, oskeystoretest.NewFake(), oskeystoretest.NewPromptFake())
		st := checkKeychainVaultIdentity()(ctx)
		assert.True(t, st.OK)
		assert.False(t, st.Warn)
		assert.Contains(t, st.Detail, "no vault identity")
	})
	t.Run("password on read", func(t *testing.T) {
		p := oskeystoretest.NewPromptFake()
		set(t, p, protectedItem.Service, acct)
		use(t, oskeystoretest.NewFake(), p)
		st := checkKeychainVaultIdentity()(ctx)
		assert.False(t, st.Warn)
		assert.Contains(t, st.Detail, "password-on-read (enforced by macOS)")
		assert.Zero(t, p.ValueReads(), "the check never reads a value")
		assert.Zero(t, p.Prompts())
	})
	for _, c := range []struct {
		name string
		p    oskeystore.Protection
	}{{"weakened", oskeystore.ProtectionWeakened}, {"default", oskeystore.ProtectionDefault}, {"unknown", oskeystore.ProtectionUnknown}} {
		t.Run(c.name, func(t *testing.T) {
			p := oskeystoretest.NewPromptFake()
			set(t, p, protectedItem.Service, acct)
			p.SetProtection(protectedItem, c.p)
			use(t, oskeystoretest.NewFake(), p)
			st := checkKeychainVaultIdentity()(ctx)
			assert.True(t, st.OK)
			assert.True(t, st.Warn)
			assert.Contains(t, st.Detail, "are "+string(c.p))
			assert.Contains(t, st.Fix, "keylatch doctor --fix")
		})
	}
	t.Run("a protection that cannot be read is unknown", func(t *testing.T) {
		p := oskeystoretest.NewPromptFake()
		set(t, p, protectedItem.Service, acct)
		use(t, oskeystoretest.NewFake(), &failingProtection{Fake: p})
		st := checkKeychainVaultIdentity()(ctx)
		assert.True(t, st.Warn)
		assert.Contains(t, st.Detail, "are unknown")
	})
	t.Run("plain copies", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		set(t, f, oskeystore.ServiceVaultIdentity, acct)
		set(t, f, oskeystore.LegacyServiceVaultKEK, acct)
		set(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch")
		use(t, f, oskeystoretest.NewPromptFake())
		st := checkKeychainVaultIdentity()(ctx)
		assert.True(t, st.Warn)
		assert.Contains(t, st.Detail, "1 vault identity not protected by macOS under "+oskeystore.ServiceVaultIdentity)
		assert.Contains(t, st.Detail, "1 vault identity not protected by macOS under "+oskeystore.LegacyServiceVaultKEK, "the file key does not count")
		assert.Zero(t, f.ValueReads())
		assert.Contains(t, st.Fix, "Keychain Access", "how to remove an old copy that stays")
	})
	t.Run("an interrupted re-own", func(t *testing.T) {
		plain, p := oskeystoretest.NewPair()
		set(t, p, protectedItem.Service, acct)
		set(t, plain, oskeystore.ReownService, protectedItem.Service+"\n"+acct)
		set(t, plain, oskeystore.ReownService, oskeystore.ServiceSecret+"\nother")
		use(t, plain, p)
		st := checkKeychainVaultIdentity()(ctx)
		assert.True(t, st.Warn)
		assert.Contains(t, st.Detail, "1 interrupted re-own(s) of the vault identity")
		assert.Contains(t, st.Fix, "keylatch doctor --fix")
	})
	t.Run("keychain unavailable or failing", func(t *testing.T) {
		useKeystore(t, nil, &oskeystore.UnavailableError{Reason: "no keychain here"})
		assert.Contains(t, checkKeychainVaultIdentity()(ctx).Detail, "no keychain here")

		useKeystore(t, oskeystoretest.NewFake(), nil)
		openPasswordPromptStore = func() (oskeystore.Store, error) { return nil, &oskeystore.UnavailableError{Reason: "no prompt store"} }
		assert.Contains(t, checkKeychainVaultIdentity()(ctx).Detail, "no prompt store")

		p := oskeystoretest.NewPromptFake()
		p.FailNext("list", errors.New("boom"))
		use(t, oskeystoretest.NewFake(), p)
		st := checkKeychainVaultIdentity()(ctx)
		assert.False(t, st.Warn)
		assert.Contains(t, st.Detail, "cannot list the keychain: boom")

		f := oskeystoretest.NewFake()
		f.FailNext("list", errors.New("boom"))
		use(t, f, oskeystoretest.NewPromptFake())
		assert.Contains(t, checkKeychainVaultIdentity()(ctx).Detail, "cannot list the keychain: boom")
	})
}

// failingProtection cannot tell how an item is protected.
type failingProtection struct{ *oskeystoretest.Fake }

func (failingProtection) Protection(context.Context, string, string) (oskeystore.Protection, error) {
	return "", errors.New("no access list")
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
	assert.Contains(t, st.Fix, "docs/vaults/index.md#switching-vaults")
}

// hangingStore answers nothing until its context ends, like a keychain call waiting on a prompt nobody sees.
type hangingStore struct{ oskeystore.Store }

func (hangingStore) List(ctx context.Context, _ string) ([]string, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestKeychainChecksSkipInsteadOfWaitingOnAPrompt(t *testing.T) {
	_, lookup := mxDoctorEnv(t, nil)
	useKeystore(t, hangingStore{oskeystoretest.NewFake()}, nil)
	prevBound, prevPrompt := keychainBound, openPasswordPromptStore
	keychainBound = 20 * time.Millisecond
	openPasswordPromptStore = func() (oskeystore.Store, error) { return hangingStore{oskeystoretest.NewFake()}, nil }
	t.Cleanup(func() { keychainBound, openPasswordPromptStore = prevBound, prevPrompt })

	for name, check := range map[string]Check{
		"backend.keychain":        checkBackendKeychain(lookup),
		"keychain.items":          checkKeychainItems(),
		"keychain.vault_identity": checkKeychainVaultIdentity(),
	} {
		start := time.Now()
		st := check(context.Background())
		assert.Less(t, time.Since(start), 5*time.Second, name)
		assert.True(t, st.OK, name)
		assert.False(t, st.Warn, name)
		assert.Contains(t, st.Detail, "skipped: the OS keychain did not answer", name)
	}
}

func TestKeychainChecksReportAStoppedParentNotATimeout(t *testing.T) {
	_, lookup := mxDoctorEnv(t, nil)
	useKeystore(t, hangingStore{oskeystoretest.NewFake()}, nil)
	prevBound := keychainBound
	keychainBound = time.Minute
	t.Cleanup(func() { keychainBound = prevBound })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	st := checkKeychainItems()(ctx)
	assert.Contains(t, st.Detail, "the keychain check was stopped: context canceled")
	assert.NotContains(t, st.Detail, "did not answer")
	st = checkBackendKeychain(lookup)(ctx)
	assert.NotContains(t, st.Detail, "did not answer")
}
