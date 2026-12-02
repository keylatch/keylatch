package kek

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

var (
	bg      = context.Background()
	kekItem = oskeystore.Item{Service: oskeystore.ServiceFileKEK, Account: oskeystore.FileKEKAccount}
	keyText = hex.EncodeToString(bytes.Repeat([]byte{7}, 32))
)

// useKeystore serves f as the plain store and returns the fake that serves as the password-on-read store.
// resetHeldIdentities forgets the identities the process holds, so tests do not see each other's.
func resetHeldIdentities() {
	heldIdentities.Lock()
	defer heldIdentities.Unlock()
	for a := range heldIdentities.byAccount {
		dropHeldLocked(a)
	}
}

// useKeystore opens f as the plain store and returns its password-on-read view; both share one keychain.
func useKeystore(t *testing.T, f *oskeystoretest.Fake) *oskeystoretest.Fake {
	t.Helper()
	protected := f.PromptView()
	resetHeldIdentities()
	t.Cleanup(resetHeldIdentities)
	prev, prevPrompt := openOSKeystore, openPasswordPromptStore
	openOSKeystore = func() (oskeystore.Store, error) { return f, nil }
	openPasswordPromptStore = func() (oskeystore.Store, error) { return protected, nil }
	t.Cleanup(func() { openOSKeystore, openPasswordPromptStore = prev, prevPrompt })
	return protected
}

func setItem(t *testing.T, f *oskeystoretest.Fake, service, account, value string) {
	t.Helper()
	require.NoError(t, f.Set(bg, service, account, []byte(value)))
}

func TestKeychainKEK_WrapsWithTheKeychainItem(t *testing.T) {
	f := oskeystoretest.NewFake()
	setItem(t, f, kekItem.Service, kekItem.Account, keyText)
	useKeystore(t, f)

	k, err := KeychainKEK()
	require.NoError(t, err)
	assert.Equal(t, "keychain", k.Type())
	assert.Equal(t, "keylatch-vault-kek", k.ID(), "existing keyring files record this name")
	wrapped, err := k.Wrap([]byte("dek"))
	require.NoError(t, err)
	dek, err := k.Unwrap(wrapped)
	require.NoError(t, err)
	assert.Equal(t, "dek", string(dek))

	_, err = k.Unwrap([]byte("short"))
	require.ErrorIs(t, err, ErrKEKUnavailable)
	wrapped[len(wrapped)-1] ^= 1
	_, err = k.Unwrap(wrapped)
	require.ErrorIs(t, err, ErrKEKUnavailable)
}

func TestKeychainKEK_MovesTheOldKeyOnFirstUse(t *testing.T) {
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "vault-0123456789abcdef", keyText)
	useKeystore(t, f)

	_, err := KeychainKEK()
	require.NoError(t, err)
	_, err = f.Get(bg, kekItem.Service, kekItem.Account)
	require.NoError(t, err)
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, "keylatch")
	assert.ErrorIs(t, err, oskeystore.ErrNotFound)
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, "vault-0123456789abcdef")
	assert.NoError(t, err, "the vault identity is not the file key")
}

func TestKeychainKEK_Failures(t *testing.T) {
	t.Run("nothing stored", func(t *testing.T) {
		useKeystore(t, oskeystoretest.NewFake())
		_, err := KeychainKEK()
		require.ErrorIs(t, err, ErrKEKUnavailable)
	})
	t.Run("several old keys", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		setItem(t, f, oskeystore.LegacyServiceVaultKEK, "a", keyText)
		setItem(t, f, oskeystore.LegacyServiceVaultKEK, "b", keyText)
		useKeystore(t, f)
		_, err := KeychainKEK()
		require.ErrorIs(t, err, ErrKEKUnavailable)
		assert.ErrorContains(t, err, "doctor --fix")
	})
	t.Run("short key", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		setItem(t, f, kekItem.Service, kekItem.Account, "abcd")
		useKeystore(t, f)
		_, err := KeychainKEK()
		require.ErrorIs(t, err, ErrKEKUnavailable)
	})
	t.Run("not hex", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		setItem(t, f, kekItem.Service, kekItem.Account, string(bytes.Repeat([]byte("zz"), 32)))
		useKeystore(t, f)
		_, err := KeychainKEK()
		require.ErrorIs(t, err, ErrKEKUnavailable)
	})
	t.Run("keychain unavailable", func(t *testing.T) {
		prev := openOSKeystore
		openOSKeystore = func() (oskeystore.Store, error) { return nil, &oskeystore.UnavailableError{Reason: "none"} }
		t.Cleanup(func() { openOSKeystore = prev })
		_, err := KeychainKEK()
		require.ErrorIs(t, err, ErrKEKUnavailable)
	})
	t.Run("listing the old items fails", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		f.FailNext("list", errors.New("boom"))
		useKeystore(t, f)
		_, err := KeychainKEK()
		require.ErrorIs(t, err, ErrKEKUnavailable)
	})
}

func TestMigrateLegacyKeychain(t *testing.T) {
	const vault = "vault-0123456789abcdef"
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, vault, keyText)
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	protected := useKeystore(t, f)

	moved, _, err := MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.NoError(t, err)
	assert.Equal(t, 2, moved)
	assert.Equal(t, 1, protected.Prompts(), "one read-back of the protected item")
	_, err = protected.Get(bg, oskeystore.ServiceProtectedVaultIdentity, vault)
	require.NoError(t, err)
	got, err := oskeystore.ProtectionOf(bg, f, oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: vault})
	require.NoError(t, err)
	assert.Equal(t, oskeystore.ProtectionPasswordOnRead, got, "the identity is never created with a default access list")
	_, err = f.Get(bg, oskeystore.ServiceVaultIdentity, vault)
	assert.ErrorIs(t, err, oskeystore.ErrNotFound)
	_, err = f.Get(bg, kekItem.Service, kekItem.Account)
	require.NoError(t, err, "the file key stays in the plain store")
	left, err := f.List(bg, oskeystore.LegacyServiceVaultKEK)
	require.NoError(t, err)
	assert.Empty(t, left)

	moved, _, err = MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.NoError(t, err)
	assert.Zero(t, moved)
}

func TestMigrateLegacyKeychain_DeniedPromptKeepsTheOldIdentityAndDropsTheCopy(t *testing.T) {
	const vault = "vault-0123456789abcdef"
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, vault, keyText)
	protected := useKeystore(t, f)
	protected.DenyPrompts(true)

	moved, _, err := MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.ErrorIs(t, err, oskeystore.ErrDenied)
	assert.Zero(t, moved)
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, vault)
	assert.NoError(t, err)
	held, err := protected.List(bg, oskeystore.ServiceProtectedVaultIdentity)
	require.NoError(t, err)
	assert.Empty(t, held)
}

// Where the OS has no password-protected store (Linux, Windows) the identity keeps moving to the plain service.
func TestMigrateLegacyKeychain_WithoutAProtectedStoreTheIdentityMovesToThePlainService(t *testing.T) {
	const vault = "vault-0123456789abcdef"
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, vault, keyText)
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	useKeystore(t, f)
	openPasswordPromptStore = func() (oskeystore.Store, error) { return nil, &oskeystore.UnavailableError{Reason: "none"} }

	moved, _, err := MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.NoError(t, err)
	assert.Equal(t, 2, moved)
	_, err = f.Get(bg, oskeystore.ServiceVaultIdentity, vault)
	assert.NoError(t, err)
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, vault)
	assert.ErrorIs(t, err, oskeystore.ErrNotFound)
}

func TestMigrateLegacyKeychain_AFailingProtectedStoreLeavesTheIdentity(t *testing.T) {
	const vault = "vault-0123456789abcdef"
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, vault, keyText)
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	useKeystore(t, f)
	openPasswordPromptStore = func() (oskeystore.Store, error) { return nil, errors.New("boom") }

	moved, _, err := MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.ErrorContains(t, err, "boom")
	assert.Equal(t, 1, moved, "the file key still moves")
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, vault)
	assert.NoError(t, err)
}

func TestMigrateLegacyKeychain_KeepsANewerCurrentItem(t *testing.T) {
	f := oskeystoretest.NewFake()
	setItem(t, f, kekItem.Service, kekItem.Account, keyText)
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	useKeystore(t, f)

	moved, _, err := MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.NoError(t, err)
	assert.Equal(t, 1, moved, "an equal leftover is removed")
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, "keylatch")
	assert.ErrorIs(t, err, oskeystore.ErrNotFound)

	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", hex.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	moved, _, err = MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.ErrorContains(t, err, "differs")
	assert.Zero(t, moved)
	got, _ := f.Get(bg, kekItem.Service, kekItem.Account)
	assert.Equal(t, keyText, string(got), "the current item is never overwritten")
}

func TestMigrateLegacyKeychain_ReportsEachFailureAndKeepsGoing(t *testing.T) {
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "a", keyText)
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "b", keyText)
	useKeystore(t, f)
	_, _, err := MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.ErrorContains(t, err, "several old keychain keys")

	f = oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	useKeystore(t, f)
	f.FailNext("delete", errors.New("locked"))
	moved, _, err := MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.ErrorIs(t, err, oskeystore.ErrLegacyKept)
	assert.Equal(t, 1, moved)

	f = oskeystoretest.NewFake()
	f.FailNext("list", errors.New("boom"))
	_, _, err = MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.ErrorContains(t, err, "boom")
}

func TestMigrateLegacyKeychain_FailedMove(t *testing.T) {
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	useKeystore(t, f)
	f.Foreign(oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: "keylatch"})
	moved, _, err := MigrateLegacyKeychain(bg, f, acceptAnyIdentity)
	require.ErrorIs(t, err, oskeystore.ErrDenied)
	assert.Zero(t, moved)
}

// plantingStore creates the target right after the first look found nothing, as another process would.
type plantingStore struct {
	*oskeystoretest.Fake
	value  string
	looked bool
}

func (p *plantingStore) Readable(ctx context.Context, service, account string) error {
	err := p.Fake.Readable(ctx, service, account)
	if service == kekItem.Service && !p.looked {
		p.looked = true
		_ = p.Set(ctx, service, account, []byte(p.value))
	}
	return err
}

func TestMigrateLegacyKeychain_DoesNotOverwriteAnItemThatAppeared(t *testing.T) {
	other := hex.EncodeToString(bytes.Repeat([]byte{9}, 32))
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	p := &plantingStore{Fake: f, value: other}
	useKeystore(t, f)

	moved, _, err := MigrateLegacyKeychain(bg, p, acceptAnyIdentity)
	require.ErrorContains(t, err, "differs")
	assert.Zero(t, moved)
	got, _ := f.Get(bg, kekItem.Service, kekItem.Account)
	assert.Equal(t, other, string(got), "the item that appeared is kept")
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, "keylatch")
	assert.NoError(t, err, "the old item is kept")
}

func TestMigrateLegacyKeychain_AppearedEqualItemRemovesTheOldOne(t *testing.T) {
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	p := &plantingStore{Fake: f, value: keyText}
	useKeystore(t, f)

	moved, _, err := MigrateLegacyKeychain(bg, p, acceptAnyIdentity)
	require.NoError(t, err)
	assert.Equal(t, 1, moved)
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, "keylatch")
	assert.ErrorIs(t, err, oskeystore.ErrNotFound)
}

func TestProtectVaultIdentities(t *testing.T) {
	const (
		plainOnly = "vault-0000000000000001"
		sameBoth  = "vault-0000000000000002"
		diffBoth  = "vault-0000000000000003"
		legacy    = "vault-0000000000000004"
		weak      = "vault-0000000000000005"
	)
	other := hex.EncodeToString(bytes.Repeat([]byte{9}, 32))
	f := oskeystoretest.NewFake()
	protected := useKeystore(t, f)
	for _, a := range []string{plainOnly, sameBoth, diffBoth} {
		setItem(t, f, oskeystore.ServiceVaultIdentity, a, keyText)
	}
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, legacy, keyText)
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	require.NoError(t, protected.Set(bg, oskeystore.ServiceProtectedVaultIdentity, sameBoth, []byte(keyText)))
	require.NoError(t, protected.Set(bg, oskeystore.ServiceProtectedVaultIdentity, diffBoth, []byte(other)))
	require.NoError(t, protected.Set(bg, oskeystore.ServiceProtectedVaultIdentity, weak, []byte(keyText)))
	protected.SetProtection(oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: weak}, oskeystore.ProtectionWeakened)

	done, _, err := ProtectVaultIdentities(bg, acceptAnyIdentity)
	require.ErrorContains(t, err, "differs")
	assert.Equal(t, 4, done, "plain moved, legacy moved, equal duplicate removed, weakened re-created")

	for _, a := range []string{plainOnly, sameBoth, legacy, weak} {
		got, err := protected.Get(bg, oskeystore.ServiceProtectedVaultIdentity, a)
		require.NoError(t, err, a)
		assert.Equal(t, keyText, string(got), a)
	}
	got, _ := protected.Get(bg, oskeystore.ServiceProtectedVaultIdentity, diffBoth)
	assert.Equal(t, other, string(got), "a differing protected item is never overwritten")
	left, err := f.List(bg, oskeystore.ServiceVaultIdentity)
	require.NoError(t, err)
	assert.Equal(t, []string{diffBoth}, left, "only the differing plain copy is kept")
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, "keylatch")
	assert.NoError(t, err, "a file key is not a vault identity")
	p, err := oskeystore.ProtectionOf(bg, protected, oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: weak})
	require.NoError(t, err)
	assert.Equal(t, oskeystore.ProtectionPasswordOnRead, p)

	done, _, err = ProtectVaultIdentities(bg, acceptAnyIdentity)
	require.ErrorContains(t, err, "differs")
	assert.Zero(t, done)
}

func TestProtectVaultIdentities_Failures(t *testing.T) {
	t.Run("no plain store", func(t *testing.T) {
		useKeystore(t, oskeystoretest.NewFake())
		openOSKeystore = func() (oskeystore.Store, error) { return nil, &oskeystore.UnavailableError{Reason: "none"} }
		_, _, err := ProtectVaultIdentities(bg, acceptAnyIdentity)
		require.ErrorIs(t, err, oskeystore.ErrUnavailable)
	})
	t.Run("no protected store", func(t *testing.T) {
		useKeystore(t, oskeystoretest.NewFake())
		openPasswordPromptStore = func() (oskeystore.Store, error) { return nil, &oskeystore.UnavailableError{Reason: "none"} }
		_, _, err := ProtectVaultIdentities(bg, acceptAnyIdentity)
		require.ErrorIs(t, err, oskeystore.ErrUnavailable)
	})
	t.Run("denied prompt keeps the plain identity", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		protected := useKeystore(t, f)
		protected.DenyPrompts(true)
		setItem(t, f, oskeystore.ServiceVaultIdentity, "vault-0000000000000001", keyText)
		done, _, err := ProtectVaultIdentities(bg, acceptAnyIdentity)
		require.ErrorIs(t, err, oskeystore.ErrDenied)
		assert.Zero(t, done)
		_, err = f.Get(bg, oskeystore.ServiceVaultIdentity, "vault-0000000000000001")
		assert.NoError(t, err)
	})
	t.Run("listing fails", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		useKeystore(t, f)
		f.FailNext("list", errors.New("boom"))
		f.FailNext("list", errors.New("boom"))
		_, _, err := ProtectVaultIdentities(bg, acceptAnyIdentity)
		require.ErrorContains(t, err, "boom")
	})
	t.Run("listing the protected items fails", func(t *testing.T) {
		protected := useKeystore(t, oskeystoretest.NewFake())
		protected.FailNext("list", errors.New("boom"))
		_, _, err := ProtectVaultIdentities(bg, acceptAnyIdentity)
		require.ErrorContains(t, err, "boom")
	})
	t.Run("re-creating a weakened item fails", func(t *testing.T) {
		protected := useKeystore(t, oskeystoretest.NewFake())
		it := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000001"}
		require.NoError(t, protected.Set(bg, it.Service, it.Account, []byte(keyText)))
		protected.SetProtection(it, oskeystore.ProtectionWeakened)
		protected.FailNext("set", errors.New("boom"))
		done, _, err := ProtectVaultIdentities(bg, acceptAnyIdentity)
		require.ErrorContains(t, err, "boom")
		assert.Zero(t, done)
	})
}
