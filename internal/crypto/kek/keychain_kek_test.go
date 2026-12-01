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

func useKeystore(t *testing.T, f *oskeystoretest.Fake) {
	t.Helper()
	prev, prevConfirm := openOSKeystore, vaultIdentityConfirm
	openOSKeystore = func() (oskeystore.Store, error) { return f, nil }
	vaultIdentityConfirm = func(context.Context, string) error { return nil }
	t.Cleanup(func() { openOSKeystore, vaultIdentityConfirm = prev, prevConfirm })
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
	useKeystore(t, f)
	confirmed := 0
	vaultIdentityConfirm = func(context.Context, string) error { confirmed++; return nil }

	moved, err := MigrateLegacyKeychain(bg, f)
	require.NoError(t, err)
	assert.Equal(t, 2, moved)
	assert.Equal(t, 1, confirmed)
	_, err = f.Get(bg, oskeystore.ServiceVaultIdentity, vault)
	require.NoError(t, err)
	_, err = f.Get(bg, kekItem.Service, kekItem.Account)
	require.NoError(t, err)
	left, err := f.List(bg, oskeystore.LegacyServiceVaultKEK)
	require.NoError(t, err)
	assert.Empty(t, left)

	moved, err = MigrateLegacyKeychain(bg, f)
	require.NoError(t, err)
	assert.Zero(t, moved)
	assert.Equal(t, 1, confirmed, "nothing to confirm when nothing is left")
}

func TestMigrateLegacyKeychain_RefusedConfirmationMovesNoIdentity(t *testing.T) {
	const vault = "vault-0123456789abcdef"
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, vault, keyText)
	useKeystore(t, f)
	vaultIdentityConfirm = func(context.Context, string) error { return errors.New("declined") }

	moved, err := MigrateLegacyKeychain(bg, f)
	require.ErrorContains(t, err, "declined")
	assert.Zero(t, moved)
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, vault)
	assert.NoError(t, err)
}

func TestMigrateLegacyKeychain_KeepsANewerCurrentItem(t *testing.T) {
	f := oskeystoretest.NewFake()
	setItem(t, f, kekItem.Service, kekItem.Account, keyText)
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	useKeystore(t, f)

	moved, err := MigrateLegacyKeychain(bg, f)
	require.NoError(t, err)
	assert.Equal(t, 1, moved, "an equal leftover is removed")
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, "keylatch")
	assert.ErrorIs(t, err, oskeystore.ErrNotFound)

	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", hex.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	moved, err = MigrateLegacyKeychain(bg, f)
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
	_, err := MigrateLegacyKeychain(bg, f)
	require.ErrorContains(t, err, "several old keychain keys")

	f = oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	useKeystore(t, f)
	f.FailNext("delete", errors.New("locked"))
	moved, err := MigrateLegacyKeychain(bg, f)
	require.ErrorIs(t, err, oskeystore.ErrLegacyKept)
	assert.Equal(t, 1, moved)

	f = oskeystoretest.NewFake()
	f.FailNext("list", errors.New("boom"))
	_, err = MigrateLegacyKeychain(bg, f)
	require.ErrorContains(t, err, "boom")
}

func TestMigrateLegacyKeychain_FailedMove(t *testing.T) {
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	useKeystore(t, f)
	f.Foreign(oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: "keylatch"})
	moved, err := MigrateLegacyKeychain(bg, f)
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
		_ = p.Fake.Set(ctx, service, account, []byte(p.value))
	}
	return err
}

func TestMigrateLegacyKeychain_DoesNotOverwriteAnItemThatAppeared(t *testing.T) {
	other := hex.EncodeToString(bytes.Repeat([]byte{9}, 32))
	f := oskeystoretest.NewFake()
	setItem(t, f, oskeystore.LegacyServiceVaultKEK, "keylatch", keyText)
	p := &plantingStore{Fake: f, value: other}
	useKeystore(t, f)

	moved, err := MigrateLegacyKeychain(bg, p)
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

	moved, err := MigrateLegacyKeychain(bg, p)
	require.NoError(t, err)
	assert.Equal(t, 1, moved)
	_, err = f.Get(bg, oskeystore.LegacyServiceVaultKEK, "keylatch")
	assert.ErrorIs(t, err, oskeystore.ErrNotFound)
}
