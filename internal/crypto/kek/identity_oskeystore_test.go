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
	"github.com/keylatch/keylatch/internal/presence"
)

func osStoreForTest(t *testing.T, fake *oskeystoretest.Fake, confirm func(context.Context, string) error, legacy func(oskeystore.Store, string) []oskeystore.Legacy) IdentityStore {
	t.Helper()
	prev := openOSKeystore
	openOSKeystore = func() (oskeystore.Store, error) { return fake, nil }
	t.Cleanup(func() { openOSKeystore = prev })
	s := newOSIdentityStore("secret-service", confirm, legacy)
	require.NotNil(t, s)
	return s
}

func idBytes(b byte) []byte { return bytes.Repeat([]byte{b}, identitySize) }

func TestOSIdentityStore_RoundTripKeepsEarlierTextFormat(t *testing.T) {
	fake := oskeystoretest.NewFake()
	s := osStoreForTest(t, fake, nil, nil)
	require.NoError(t, s.Store("vault-01", idBytes(0xab)))
	raw, err := fake.Get(context.Background(), oskeystore.ServiceVaultIdentity, "vault-01")
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(idBytes(0xab)), string(raw))

	got, err := s.Load("vault-01")
	require.NoError(t, err)
	assert.Equal(t, idBytes(0xab), got)

	require.NoError(t, s.Delete("vault-01"))
	_, err = s.Load("vault-01")
	require.ErrorIs(t, err, ErrIdentityNotFound)
	require.ErrorIs(t, s.Delete("vault-01"), ErrIdentityNotFound)
}

func TestOSIdentityStore_RejectsUnsafeAccounts(t *testing.T) {
	s := osStoreForTest(t, oskeystoretest.NewFake(), nil, nil)
	require.Error(t, s.Store("a -w leak\nadd", idBytes(1)))
	_, err := s.Load("A B")
	require.Error(t, err)
	require.Error(t, s.Delete(""))
}

func TestOSIdentityStore_ConfirmsOnceForItemsItDidNotStore(t *testing.T) {
	fake := oskeystoretest.NewFake()
	var asked []string
	confirm := func(_ context.Context, account string) error { asked = append(asked, account); return nil }
	s := osStoreForTest(t, fake, confirm, nil)

	require.NoError(t, s.Store("vault-01", idBytes(1)))
	_, err := s.Load("vault-01")
	require.NoError(t, err)
	assert.Empty(t, asked, "no confirmation for the identity this process just stored")

	_, err = osStoreForTest(t, fake, confirm, nil).Load("vault-01")
	require.NoError(t, err)
	assert.Equal(t, []string{"vault-01"}, asked)
}

func TestOSIdentityStore_RefusedConfirmationReadsNothing(t *testing.T) {
	fake := oskeystoretest.NewFake()
	require.NoError(t, fake.Set(context.Background(), oskeystore.ServiceVaultIdentity, "vault-01", []byte(hex.EncodeToString(idBytes(1)))))
	s := osStoreForTest(t, fake, func(context.Context, string) error { return errors.New("not confirmed") }, nil)
	_, err := s.Load("vault-01")
	require.ErrorContains(t, err, "not confirmed")
	assert.Zero(t, fake.ValueReads())
}

func TestOSIdentityStore_MovesAndDeletesLegacyItems(t *testing.T) {
	fake := oskeystoretest.NewFake()
	old := oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: "vault-01"}
	require.NoError(t, fake.Set(context.Background(), old.Service, old.Account, []byte(hex.EncodeToString(idBytes(9)))))
	legacy := func(oskeystore.Store, string) []oskeystore.Legacy {
		return []oskeystore.Legacy{{Store: fake, Item: old}}
	}
	s := osStoreForTest(t, fake, nil, legacy)

	got, err := s.Load("vault-01")
	require.NoError(t, err)
	assert.Equal(t, idBytes(9), got)
	_, err = fake.Get(context.Background(), old.Service, old.Account)
	require.ErrorIs(t, err, oskeystore.ErrNotFound)
	_, err = fake.Get(context.Background(), oskeystore.ServiceVaultIdentity, "vault-01")
	require.NoError(t, err)
}

func TestOSIdentityStore_DeleteRemovesLegacyCopies(t *testing.T) {
	fake := oskeystoretest.NewFake()
	old := oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: "vault-01"}
	require.NoError(t, fake.Set(context.Background(), old.Service, old.Account, []byte("x")))
	s := osStoreForTest(t, fake, nil, func(oskeystore.Store, string) []oskeystore.Legacy {
		return []oskeystore.Legacy{{Store: fake, Item: old}}
	})
	require.NoError(t, s.Delete("vault-01"))
	_, err := fake.Get(context.Background(), old.Service, old.Account)
	require.ErrorIs(t, err, oskeystore.ErrNotFound)
}

func TestOSIdentityStore_ReportsStoreFailures(t *testing.T) {
	fake := oskeystoretest.NewFake()
	s := osStoreForTest(t, fake, nil, nil)
	fake.FailNext("set", oskeystore.ErrDenied)
	require.ErrorIs(t, s.Store("vault-01", idBytes(1)), oskeystore.ErrDenied)
	fake.FailNext("get", oskeystore.ErrDenied)
	_, err := s.Load("vault-01")
	require.ErrorIs(t, err, oskeystore.ErrDenied)
	assert.NotErrorIs(t, err, ErrIdentityNotFound)
	fake.FailNext("delete", oskeystore.ErrDenied)
	require.ErrorIs(t, s.Delete("vault-01"), oskeystore.ErrDenied)

	require.NoError(t, fake.Set(context.Background(), oskeystore.ServiceVaultIdentity, "vault-01", []byte("not-hex")))
	_, err = s.Load("vault-01")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrIdentityNotFound)
}

func TestOSIdentityStore_UnavailableKeystoreYieldsNoStore(t *testing.T) {
	prev := openOSKeystore
	openOSKeystore = func() (oskeystore.Store, error) { return nil, &oskeystore.UnavailableError{Reason: "none"} }
	t.Cleanup(func() { openOSKeystore = prev })
	assert.Nil(t, newOSIdentityStore("secret-service", nil, nil))
}

func TestMacOSLegacyIdentitiesNameTheLoginAndDataProtectionItems(t *testing.T) {
	fake := oskeystoretest.NewFake()
	got := macOSLegacyIdentities(fake, "vault-01")
	require.Len(t, got, 2)
	assert.Equal(t, oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: "vault-01"}, got[0].Item)
	assert.Same(t, fake, got[0].Store)
	_, err := got[1].Store.Get(context.Background(), got[1].Item.Service, got[1].Item.Account)
	assert.ErrorIs(t, err, oskeystore.ErrNotFound)
}

func TestConfirmVaultIdentityFailsClosedWithoutAPlatformMethod(t *testing.T) {
	restore := presence.SetDefault(&presence.Requirer{})
	t.Cleanup(restore)
	err := confirmVaultIdentity(context.Background(), "vault-01")
	require.ErrorContains(t, err, "Touch ID or the account password")
}

type stubMethod struct{ err error }

func (stubMethod) Name() string { return "stub" }
func (m stubMethod) Confirm(context.Context, presence.Action, string) error {
	return m.err
}

func TestConfirmVaultIdentityPassesAndRefuses(t *testing.T) {
	restore := presence.SetDefault(&presence.Requirer{Platform: stubMethod{}})
	t.Cleanup(restore)
	require.NoError(t, confirmVaultIdentity(context.Background(), "vault-01"))

	restore()
	restore = presence.SetDefault(&presence.Requirer{Platform: stubMethod{err: errors.New("cancelled")}})
	t.Cleanup(restore)
	require.ErrorIs(t, confirmVaultIdentity(context.Background(), "vault-01"), presence.ErrDenied)
}
