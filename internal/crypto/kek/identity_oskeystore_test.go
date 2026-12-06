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
	assert.ErrorContains(t, err, "needs the login keychain password, which cannot be asked over SSH; run this at the Mac, or there switch")
	assert.ErrorContains(t, err, "cannot be asked over SSH")
	assert.ErrorContains(t, err, "config keys rotate --to passphrase")
	assert.ErrorContains(t, err, oskeystore.VaultIdentitySSHAdvice)
	assert.NotErrorIs(t, err, ErrIdentityNotFound)
}

// openingVault returns a vault identity whose reference names account and a keyring wrapped under wrapWith,
// so unwrapping through the KEK it returns is the vault opening.
func openingVault(t *testing.T, s IdentityStore, account string, wrapWith []byte) (VaultIdentity, []byte, []byte) {
	t.Helper()
	v := VaultIdentity{Path: t.TempDir() + "/identity", Store: s}
	require.NoError(t, writeFileAtomic(v.RefPath(), []byte(`{"store":"`+s.Name()+`","account":"`+account+`"}`)))
	salt := bytes.Repeat([]byte{5}, 32)
	signer, err := IdentityKEK(wrapWith, salt)
	require.NoError(t, err)
	wrapped, err := signer.Wrap(bytes.Repeat([]byte{3}, 32))
	require.NoError(t, err)
	return v, salt, wrapped
}

func protectedItem(account string) oskeystore.Item {
	return oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: account}
}

func TestMacIdentityStore_LoadReturnsAnOldCopyWithoutMovingIt(t *testing.T) {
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
			assert.ErrorIs(t, protected.Readable(bg, protectedItem(account).Service, account), oskeystore.ErrNotFound, "nothing is written into the protected item")
			raw, err := plain.Get(bg, old.Service, old.Account)
			require.NoError(t, err)
			assert.Equal(t, idText(9), string(raw), "the old copy stays")
			assert.Zero(t, protected.Prompts())
		})
	}
}

func TestMacIdentityStore_OldCopyMovesOnlyAfterTheVaultOpens(t *testing.T) {
	const account = "vault-01"
	for name, old := range map[string]oskeystore.Item{
		"plain identity item": {Service: oskeystore.ServiceVaultIdentity, Account: account},
		"security tool item":  {Service: oskeystore.LegacyServiceVaultKEK, Account: account},
	} {
		t.Run(name, func(t *testing.T) {
			plain := oskeystoretest.NewFake()
			setItem(t, plain, old.Service, old.Account, idText(9))
			s, protected := macStore(t, plain)
			v, salt, wrapped := openingVault(t, s, account, idBytes(9))

			k, err := v.KEK(salt)
			require.NoError(t, err)
			assert.ErrorIs(t, protected.Readable(bg, protectedItem(account).Service, account), oskeystore.ErrNotFound, "deriving the key moves nothing")

			dek, err := k.Unwrap(wrapped)
			require.NoError(t, err)
			assert.Len(t, dek, 32)
			back, err := protected.Get(bg, protectedItem(account).Service, account)
			require.NoError(t, err)
			assert.Equal(t, idText(9), string(back))
			_, err = plain.Get(bg, old.Service, old.Account)
			assert.ErrorIs(t, err, oskeystore.ErrNotFound, "the old copy goes after the move verified")
			p, err := oskeystore.ProtectionOf(bg, protected, protectedItem(account))
			require.NoError(t, err)
			assert.Equal(t, oskeystore.ProtectionPasswordOnRead, p)
			prompts := protected.Prompts()

			_, err = k.Unwrap(wrapped)
			require.NoError(t, err)
			again, err := v.Load()
			require.NoError(t, err)
			assert.Equal(t, idBytes(9), again)
			assert.Equal(t, prompts, protected.Prompts(), "moved once; the process holds the identity")
		})
	}
}

func TestMacIdentityStore_PlantedOldCopyThatDoesNotOpenTheVaultStaysUnprotected(t *testing.T) {
	const account = "vault-01"
	plain := oskeystoretest.NewFake()
	setItem(t, plain, oskeystore.ServiceVaultIdentity, account, idText(0x66))
	s, protected := macStore(t, plain)
	v, salt, wrapped := openingVault(t, s, account, idBytes(9))

	k, err := v.KEK(salt)
	require.NoError(t, err)
	_, err = k.Unwrap(wrapped)
	require.Error(t, err)
	ZeroKEK(k)

	assert.ErrorIs(t, protected.Readable(bg, protectedItem(account).Service, account), oskeystore.ErrNotFound)
	held, err := protected.List(bg, oskeystore.ServiceProtectedVaultIdentity)
	require.NoError(t, err)
	assert.Empty(t, held)
	raw, err := plain.Get(bg, oskeystore.ServiceVaultIdentity, account)
	require.NoError(t, err)
	assert.Equal(t, idText(0x66), string(raw), "the old copy is untouched")
	assert.Zero(t, protected.Prompts())
}

func TestMacIdentityStore_MoveFailureAfterOpenIsNotFatal(t *testing.T) {
	const account = "vault-01"
	for name, arrange := range map[string]func(plain, protected *oskeystoretest.Fake){
		"the protected write fails": func(_, protected *oskeystoretest.Fake) {
			protected.FailNext("set", errors.New("no default keychain"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			plain := oskeystoretest.NewFake()
			setItem(t, plain, oskeystore.ServiceVaultIdentity, account, idText(9))
			s, protected := macStore(t, plain)
			v, salt, wrapped := openingVault(t, s, account, idBytes(9))

			k, err := v.KEK(salt)
			require.NoError(t, err)
			arrange(plain, protected)
			dek, err := k.Unwrap(wrapped)
			require.NoError(t, err, "the vault still opens")
			assert.Len(t, dek, 32)

			raw, err := plain.Get(bg, oskeystore.ServiceVaultIdentity, account)
			require.NoError(t, err)
			assert.Equal(t, idText(9), string(raw), "the old copy is kept")
			held, err := protected.List(bg, oskeystore.ServiceProtectedVaultIdentity)
			require.NoError(t, err)
			assert.Empty(t, held, "an unverified protected copy is dropped")
		})
	}
}

func TestMacIdentityStore_MoveNeverOverwritesAnItemThatAppeared(t *testing.T) {
	const account = "vault-01"
	plain := oskeystoretest.NewFake()
	setItem(t, plain, oskeystore.ServiceVaultIdentity, account, idText(9))
	s, protected := macStore(t, plain)
	v, salt, wrapped := openingVault(t, s, account, idBytes(9))
	k, err := v.KEK(salt)
	require.NoError(t, err)
	require.NoError(t, protected.Set(bg, oskeystore.ServiceProtectedVaultIdentity, account, []byte(idText(2))))

	_, err = k.Unwrap(wrapped)
	require.NoError(t, err)
	got, err := protected.Get(bg, oskeystore.ServiceProtectedVaultIdentity, account)
	require.NoError(t, err)
	assert.Equal(t, idText(2), string(got))
	_, err = plain.Get(bg, oskeystore.ServiceVaultIdentity, account)
	assert.NoError(t, err, "the old copy stays")
}

func TestMacIdentityStore_ProtectedItemIsUsedAsBefore(t *testing.T) {
	const account = "vault-01"
	plain := oskeystoretest.NewFake()
	setItem(t, plain, oskeystore.ServiceVaultIdentity, account, idText(0x66))
	s, protected := macStore(t, plain)
	require.NoError(t, s.Store(account, idBytes(9)))
	v, salt, wrapped := openingVault(t, s, account, idBytes(9))

	k, err := v.KEK(salt)
	require.NoError(t, err)
	_, err = k.Unwrap(wrapped)
	require.NoError(t, err)
	raw, err := plain.Get(bg, oskeystore.ServiceVaultIdentity, account)
	require.NoError(t, err)
	assert.Equal(t, idText(0x66), string(raw), "an old copy next to a protected item is left to doctor")
	got, err := protected.Get(bg, oskeystore.ServiceProtectedVaultIdentity, account)
	require.NoError(t, err)
	assert.Equal(t, idText(9), string(got))
}

func TestMacIdentityStore_DeniedReadOfAnOldCopyKeepsItAndSaysWhatToDo(t *testing.T) {
	plain := oskeystoretest.NewFake()
	setItem(t, plain, oskeystore.ServiceVaultIdentity, "vault-01", idText(9))
	s, protected := macStore(t, plain)
	plain.FailNext("get", oskeystore.ErrDenied)

	got, err := s.Load("vault-01")
	require.ErrorIs(t, err, oskeystore.ErrDenied)
	assert.Nil(t, got)
	assert.ErrorContains(t, err, "the vault identity is not yet protected by macOS; run `keylatch doctor --fix` at the Mac, or there switch the vault to a passphrase with `keylatch config keys rotate --to passphrase`")
	_, err = plain.Get(bg, oskeystore.ServiceVaultIdentity, "vault-01")
	assert.NoError(t, err, "the old item stays")
	assert.ErrorIs(t, protected.Readable(bg, oskeystore.ServiceProtectedVaultIdentity, "vault-01"), oskeystore.ErrNotFound)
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

func TestMacIdentityStore_ReadBackTimeoutWithStuckKeychainNamesTheItemToDelete(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)
	protected.FailNext("get", context.DeadlineExceeded)
	protected.FailNext("delete", oskeystore.ErrBusy)
	v := VaultIdentity{Path: t.TempDir() + "/identity", Store: s}

	err := v.Provision(false)
	require.ErrorIs(t, err, ErrNoOSKeyring)
	require.ErrorIs(t, err, ErrIdentityLeft)
	assert.ErrorContains(t, err, "no answer to the keychain within 1m0s")
	assert.ErrorContains(t, err, "still waiting on a dialog")
	held, lerr := protected.List(bg, oskeystore.ServiceProtectedVaultIdentity)
	require.NoError(t, lerr)
	require.Len(t, held, 1, "the busy keychain kept the item")
	assert.ErrorContains(t, err, "once the keychain dialog is closed, run `security delete-generic-password -s "+
		oskeystore.ServiceProtectedVaultIdentity+" -a "+held[0]+"`")
	assert.ErrorContains(t, err, "delete the item \""+oskeystore.ItemLabel(oskeystore.ServiceProtectedVaultIdentity, held[0])+"\" (service "+
		oskeystore.ServiceProtectedVaultIdentity+", account "+held[0]+") from the login keychain in Keychain Access")
	ok, _ := regularFileExists(v.RefPath())
	assert.False(t, ok, "no reference is written")
}

func TestMacIdentityStore_ReadBackTimeoutRemovesTheItemWhenTheKeychainAllows(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)
	protected.FailNext("get", context.DeadlineExceeded)
	v := VaultIdentity{Path: t.TempDir() + "/identity", Store: s}

	err := v.Provision(false)
	require.ErrorIs(t, err, ErrNoOSKeyring)
	assert.NotErrorIs(t, err, ErrIdentityLeft)
	held, lerr := protected.List(bg, oskeystore.ServiceProtectedVaultIdentity)
	require.NoError(t, lerr)
	assert.Empty(t, held)
}

func TestSecretServiceIdentityStore_LeftoverAdviceNamesTheKeyringItem(t *testing.T) {
	s := secretServiceStore(t, oskeystoretest.NewFake())
	a, ok := s.(leftoverAdvisor)
	require.True(t, ok)
	assert.Equal(t, "run `secret-tool clear application keylatch purpose kek account vault-01`, or delete the item "+
		"\"Keylatch: vault identity vault-01\" (service "+oskeystore.ServiceVaultIdentity+
		", account vault-01) from your keyring, for example in Seahorse or KWalletManager", a.LeftoverAdvice("vault-01"))
}

func TestMacIdentityStore_PlainTestSwitchUsesThePlainItemAndNeverPrompts(t *testing.T) {
	prev := plainMacIdentity
	plainMacIdentity = func() bool { return true }
	t.Cleanup(func() { plainMacIdentity = prev })
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)

	v := VaultIdentity{Path: t.TempDir() + "/identity", Store: s}
	require.NoError(t, v.Provision(false))
	accounts, err := plain.List(bg, oskeystore.ServiceVaultIdentity)
	require.NoError(t, err)
	require.Len(t, accounts, 1, "the identity is in the plain item")
	held, err := protected.List(bg, oskeystore.ServiceProtectedVaultIdentity)
	require.NoError(t, err)
	assert.Empty(t, held, "nothing is written to the password-on-read item")
	assert.Zero(t, protected.Prompts())
	assert.Zero(t, plain.Prompts())
}

func TestMacIdentityStore_PlainTestSwitchIsOffInThisBuild(t *testing.T) {
	assert.False(t, plainMacIdentity(), "only the end-to-end test build may keep the identity in a plain item")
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
