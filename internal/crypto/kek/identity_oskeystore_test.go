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

func secretServiceStore(t *testing.T, fake *oskeystoretest.Fake) IdentityStore {
	t.Helper()
	prev := openOSKeystore
	openOSKeystore = func() (oskeystore.Store, error) { return fake, nil }
	t.Cleanup(func() { openOSKeystore = prev })
	s := newSecretServiceIdentityStore()
	require.NotNil(t, s)
	return s
}

// macStore returns the identity store over a plain fake and a password-on-read fake.
func macStore(t *testing.T, plain *oskeystoretest.Fake) (IdentityStore, *oskeystoretest.Fake) {
	t.Helper()
	protected := useKeystore(t, plain)
	s := newMacIdentityStore()
	require.NotNil(t, s)
	return s, protected
}

func idBytes(b byte) []byte { return bytes.Repeat([]byte{b}, identitySize) }

func idText(b byte) string { return hex.EncodeToString(idBytes(b)) }

func TestSecretServiceIdentityStore_RoundTripKeepsEarlierTextFormat(t *testing.T) {
	fake := oskeystoretest.NewFake()
	s := secretServiceStore(t, fake)
	require.NoError(t, s.Store("vault-01", idBytes(0xab)))
	raw, err := fake.Get(context.Background(), oskeystore.ServiceVaultIdentity, "vault-01")
	require.NoError(t, err)
	assert.Equal(t, idText(0xab), string(raw))

	got, err := s.Load("vault-01")
	require.NoError(t, err)
	assert.Equal(t, idBytes(0xab), got)
	_, err = s.Load("vault-01")
	require.NoError(t, err)
	assert.Equal(t, 3, fake.ValueReads(), "the raw read and two loads: no process cache outside macOS")

	require.NoError(t, s.Delete("vault-01"))
	_, err = s.Load("vault-01")
	require.ErrorIs(t, err, ErrIdentityNotFound)
	require.ErrorIs(t, s.Delete("vault-01"), ErrIdentityNotFound)
}

func TestSecretServiceIdentityStore_RejectsUnsafeAccounts(t *testing.T) {
	s := secretServiceStore(t, oskeystoretest.NewFake())
	require.Error(t, s.Store("a -w leak\nadd", idBytes(1)))
	_, err := s.Load("A B")
	require.Error(t, err)
	require.Error(t, s.Delete(""))
}

func TestSecretServiceIdentityStore_ReportsStoreFailures(t *testing.T) {
	fake := oskeystoretest.NewFake()
	s := secretServiceStore(t, fake)
	fake.FailNext("set", oskeystore.ErrDenied)
	require.ErrorIs(t, s.Store("vault-01", idBytes(1)), oskeystore.ErrDenied)
	fake.FailNext("get", oskeystore.ErrDenied)
	_, err := s.Load("vault-01")
	require.ErrorIs(t, err, oskeystore.ErrDenied)
	assert.NotErrorIs(t, err, ErrIdentityNotFound)
	assert.NotContains(t, err.Error(), "keychain password", "the macOS guidance is for the macOS store only")
	fake.FailNext("delete", oskeystore.ErrDenied)
	require.ErrorIs(t, s.Delete("vault-01"), oskeystore.ErrDenied)

	require.NoError(t, fake.Set(context.Background(), oskeystore.ServiceVaultIdentity, "vault-01", []byte("not-hex")))
	_, err = s.Load("vault-01")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrIdentityNotFound)
}

func TestIdentityStores_UnavailableKeystoreYieldsNoStore(t *testing.T) {
	useKeystore(t, oskeystoretest.NewFake())
	none := func() (oskeystore.Store, error) { return nil, &oskeystore.UnavailableError{Reason: "none"} }

	openOSKeystore = none
	assert.Nil(t, newSecretServiceIdentityStore())
	assert.Nil(t, newMacIdentityStore())

	useKeystore(t, oskeystoretest.NewFake())
	openPasswordPromptStore = none
	assert.Nil(t, newMacIdentityStore())
}

func TestMacIdentityStore_RoundTripThroughTheProtectedItem(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)
	assert.Equal(t, "macos-keychain", s.Name())
	require.NoError(t, s.Store("vault-01", idBytes(0xab)))
	raw, err := protected.Get(bg, oskeystore.ServiceProtectedVaultIdentity, "vault-01")
	require.NoError(t, err)
	assert.Equal(t, idText(0xab), string(raw))
	held, err := plain.List(bg, oskeystore.ServiceVaultIdentity)
	require.NoError(t, err)
	assert.Empty(t, held, "never written to the plain store")

	before := protected.Prompts()
	got, err := s.Load("vault-01")
	require.NoError(t, err)
	assert.Equal(t, idBytes(0xab), got)
	assert.Equal(t, before+1, protected.Prompts())

	require.NoError(t, s.Delete("vault-01"))
	_, err = s.Load("vault-01")
	require.ErrorIs(t, err, ErrIdentityNotFound)
}

func TestMacIdentityStore_SecondLoadMakesNoStoreRead(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)
	require.NoError(t, s.Store("vault-01", idBytes(1)))
	first, err := s.Load("vault-01")
	require.NoError(t, err)
	reads, prompts := protected.ValueReads(), protected.Prompts()

	first[0] ^= 0xff
	second, err := s.Load("vault-01")
	require.NoError(t, err)
	assert.Equal(t, idBytes(1), second, "the cache hands out copies")
	assert.Equal(t, reads, protected.ValueReads())
	assert.Equal(t, prompts, protected.Prompts())

	require.NoError(t, s.Delete("vault-01"))
	protected.DenyPrompts(true)
	_, err = s.Load("vault-01")
	require.ErrorIs(t, err, ErrIdentityNotFound, "Delete empties the cache")
}

func TestMacIdentityStore_StoreDoesNotFillTheCache(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)
	require.NoError(t, s.Store("vault-01", idBytes(1)))
	protected.DenyPrompts(true)
	_, err := s.Load("vault-01")
	require.ErrorIs(t, err, oskeystore.ErrDenied, "a read-back after Store is a real read")
}

func TestMacIdentityStore_DeniedReadSaysWhatToDo(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)
	require.NoError(t, s.Store("vault-01", idBytes(1)))
	protected.DenyPrompts(true)
	_, err := s.Load("vault-01")
	require.ErrorIs(t, err, oskeystore.ErrDenied)
	assert.ErrorContains(t, err, "login keychain password, typed at this Mac")
	assert.ErrorContains(t, err, "cannot be asked over SSH")
	assert.ErrorContains(t, err, "config keys rotate --to passphrase")
	assert.NotErrorIs(t, err, ErrIdentityNotFound)
}

func TestMacIdentityStore_MovesEachLegacySourceOnce(t *testing.T) {
	const account = "vault-01"
	for name, old := range map[string]oskeystore.Item{
		"plain identity item": {Service: oskeystore.ServiceVaultIdentity, Account: account},
		"security tool item":  {Service: oskeystore.LegacyServiceVaultKEK, Account: account},
	} {
		t.Run(name, func(t *testing.T) {
			plain := oskeystoretest.NewFake()
			setItem(t, plain, old.Service, old.Account, idText(9))
			s, protected := macStore(t, plain)

			got, err := s.Load(account)
			require.NoError(t, err)
			assert.Equal(t, idBytes(9), got)
			_, err = plain.Get(bg, old.Service, old.Account)
			require.ErrorIs(t, err, oskeystore.ErrNotFound)
			assert.Equal(t, 1, protected.Prompts(), "the read-back is the only prompt")
			p, err := oskeystore.ProtectionOf(bg, protected, oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: account})
			require.NoError(t, err)
			assert.Equal(t, oskeystore.ProtectionPasswordOnRead, p)

			_, err = s.Load(account)
			require.NoError(t, err)
			assert.Equal(t, 1, protected.Prompts())
		})
	}
}

func TestMacIdentityStore_MovesTheDataProtectionItem(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, _ := macStore(t, plain)
	legacy := s.(*osIdentityStore).legacies("vault-01")
	require.Len(t, legacy, 3)
	assert.Equal(t, oskeystore.Item{Service: oskeystore.ServiceVaultIdentity, Account: "vault-01"}, legacy[0].Item)
	assert.Equal(t, oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: "vault-01"}, legacy[1].Item)
	assert.Same(t, plain, legacy[0].Store)
	assert.Same(t, plain, legacy[1].Store)
	_, err := legacy[2].Store.Get(bg, legacy[2].Item.Service, legacy[2].Item.Account)
	assert.ErrorIs(t, err, oskeystore.ErrNotFound, "no data protection keychain off macOS")
	assert.Equal(t, oskeystore.LegacyServiceVaultKEK, legacy[2].Item.Service)
}

func TestMacIdentityStore_DeniedMoveKeepsTheOldItemAndReturnsNothing(t *testing.T) {
	plain := oskeystoretest.NewFake()
	setItem(t, plain, oskeystore.ServiceVaultIdentity, "vault-01", idText(9))
	s, protected := macStore(t, plain)
	protected.DenyPrompts(true)

	got, err := s.Load("vault-01")
	require.ErrorIs(t, err, oskeystore.ErrDenied)
	assert.Nil(t, got)
	assert.ErrorContains(t, err, "not yet protected by macOS")
	assert.ErrorContains(t, err, "keylatch doctor --fix")
	_, err = plain.Get(bg, oskeystore.ServiceVaultIdentity, "vault-01")
	assert.NoError(t, err, "the old item stays")
	held, err := protected.List(bg, oskeystore.ServiceProtectedVaultIdentity)
	require.NoError(t, err)
	assert.Empty(t, held, "the unverified protected copy is dropped")

	protected.DenyPrompts(false)
	got, err = s.Load("vault-01")
	require.NoError(t, err, "the next run moves it")
	assert.Equal(t, idBytes(9), got)
}

func TestMacIdentityStore_FailedMoveReturnsNoBytes(t *testing.T) {
	plain := oskeystoretest.NewFake()
	setItem(t, plain, oskeystore.ServiceVaultIdentity, "vault-01", idText(9))
	s, protected := macStore(t, plain)
	protected.FailNext("set", errors.New("no default keychain"))
	got, err := s.Load("vault-01")
	require.ErrorContains(t, err, "no default keychain")
	assert.Nil(t, got)
}

func TestMacIdentityStore_DeleteRemovesEveryCopy(t *testing.T) {
	plain := oskeystoretest.NewFake()
	setItem(t, plain, oskeystore.ServiceVaultIdentity, "vault-01", idText(1))
	setItem(t, plain, oskeystore.LegacyServiceVaultKEK, "vault-01", idText(1))
	s, protected := macStore(t, plain)
	require.NoError(t, protected.Set(bg, oskeystore.ServiceProtectedVaultIdentity, "vault-01", []byte(idText(1))))
	require.NoError(t, s.Delete("vault-01"))
	for _, svc := range []string{oskeystore.ServiceVaultIdentity, oskeystore.LegacyServiceVaultKEK} {
		_, err := plain.Get(bg, svc, "vault-01")
		assert.ErrorIs(t, err, oskeystore.ErrNotFound, svc)
	}
	_, err := protected.Get(bg, oskeystore.ServiceProtectedVaultIdentity, "vault-01")
	assert.ErrorIs(t, err, oskeystore.ErrNotFound)
}

func TestMacIdentityStore_StoreInKeyringWithDeniedReadBackIsNoKeyring(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)
	protected.DenyPrompts(true)
	v := VaultIdentity{Path: t.TempDir() + "/identity", Store: s}

	err := v.Provision(false)
	require.ErrorIs(t, err, ErrNoOSKeyring)
	held, lerr := protected.List(bg, oskeystore.ServiceProtectedVaultIdentity)
	require.NoError(t, lerr)
	assert.Empty(t, held, "the item is deleted when the read-back fails")
	ok, _ := regularFileExists(v.RefPath())
	assert.False(t, ok, "no reference is written")
}

func TestMacIdentityStore_ProvisionThenLoadReadsThroughTheCache(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)
	v := VaultIdentity{Path: t.TempDir() + "/identity", Store: s}
	require.NoError(t, v.Provision(false))
	prompts := protected.Prompts()
	require.Equal(t, 1, prompts, "one prompt for the read-back")
	id, err := v.Load()
	require.NoError(t, err)
	assert.Len(t, id, identitySize)
	assert.Equal(t, prompts, protected.Prompts(), "the read-back filled the cache")
}
