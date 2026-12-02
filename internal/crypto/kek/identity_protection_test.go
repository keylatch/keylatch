package kek

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

var protectedAccount = oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0123456789abcdef"}

// failSecondSet fails the second Set, as an interrupted re-own does between the delete and the new item.
type failSecondSet struct {
	*oskeystoretest.Fake
	sets int
}

func (s *failSecondSet) Set(ctx context.Context, service, account string, v []byte) error {
	s.sets++
	if s.sets == 2 {
		return errors.New("interrupted")
	}
	return s.Fake.Set(ctx, service, account, v)
}

// One keychain, two views: an interrupted re-own of the protected identity must never be finished
// through the plain view, which would create the item with a default access list.
func TestInterruptedProtectedReownNeverLeavesADefaultItem(t *testing.T) {
	plain := oskeystoretest.NewFake()
	protected := useKeystore(t, plain)
	require.NoError(t, protected.Set(bg, protectedAccount.Service, protectedAccount.Account, []byte(idText(7))))
	require.Error(t, oskeystore.Reown(bg, &failSecondSet{Fake: protected}, protectedAccount))

	n, err := oskeystore.ResumeReown(bg, plain)
	require.NoError(t, err)
	assert.Zero(t, n, "the plain store leaves the identity staging row alone")
	_, err = plain.Get(bg, protectedAccount.Service, protectedAccount.Account)
	require.ErrorIs(t, err, oskeystore.ErrNotFound, "nothing was re-created through the plain store")

	done, _, err := ProtectVaultIdentities(bg, acceptAnyIdentity)
	require.NoError(t, err)
	assert.Equal(t, 1, done)
	p, err := oskeystore.ProtectionOf(bg, plain, protectedAccount)
	require.NoError(t, err)
	assert.Equal(t, oskeystore.ProtectionPasswordOnRead, p)
	left, err := plain.List(bg, oskeystore.ReownService)
	require.NoError(t, err)
	assert.Empty(t, left)
}

func TestProtectVaultIdentitiesRepairsDefaultAndUnknownItems(t *testing.T) {
	for _, state := range []oskeystore.Protection{oskeystore.ProtectionWeakened, oskeystore.ProtectionDefault, oskeystore.ProtectionUnknown} {
		t.Run(string(state), func(t *testing.T) {
			plain := oskeystoretest.NewFake()
			protected := useKeystore(t, plain)
			require.NoError(t, protected.Set(bg, protectedAccount.Service, protectedAccount.Account, []byte(idText(7))))
			protected.SetProtection(protectedAccount, state)

			done, _, err := ProtectVaultIdentities(bg, acceptAnyIdentity)
			require.NoError(t, err)
			assert.Equal(t, 1, done)
			p, err := oskeystore.ProtectionOf(bg, plain, protectedAccount)
			require.NoError(t, err)
			assert.Equal(t, oskeystore.ProtectionPasswordOnRead, p)
		})
	}
}

func TestMacIdentityStore_RefusesAnItemThatDoesNotAskForThePassword(t *testing.T) {
	for _, state := range []oskeystore.Protection{oskeystore.ProtectionDefault, oskeystore.ProtectionWeakened, oskeystore.ProtectionUnknown} {
		t.Run(string(state), func(t *testing.T) {
			plain := oskeystoretest.NewFake()
			s, protected := macStore(t, plain)
			require.NoError(t, protected.Set(bg, protectedAccount.Service, protectedAccount.Account, []byte(idText(7))))
			protected.SetProtection(protectedAccount, state)
			reads, prompts := protected.ValueReads(), protected.Prompts()

			got, err := s.Load(protectedAccount.Account)
			require.Error(t, err)
			assert.Nil(t, got)
			assert.ErrorContains(t, err, "keylatch doctor --fix")
			assert.Equal(t, reads, protected.ValueReads(), "the value was not read")
			assert.Equal(t, prompts, protected.Prompts())

			protected.SetProtection(protectedAccount, oskeystore.ProtectionPasswordOnRead)
			protected.PromptOnRead(protectedAccount)
			protected.DenyPrompts(true)
			_, err = s.Load(protectedAccount.Account)
			require.ErrorIs(t, err, oskeystore.ErrDenied, "nothing was cached by the refused load")
		})
	}
}

func TestMacIdentityStore_CacheIsSharedByTheProcess(t *testing.T) {
	plain := oskeystoretest.NewFake()
	first, protected := macStore(t, plain)
	require.NoError(t, first.Store("vault-01", idBytes(1)))
	_, err := first.Load("vault-01")
	require.NoError(t, err)
	prompts := protected.Prompts()

	second := newMacIdentityStore()
	got, err := second.Load("vault-01")
	require.NoError(t, err)
	assert.Equal(t, idBytes(1), got)
	assert.Equal(t, prompts, protected.Prompts(), "a second store in the process makes no read")
}

func TestMacIdentityStore_StoreForgetsTheHeldIdentity(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)
	require.NoError(t, s.Store("vault-01", idBytes(1)))
	_, err := s.Load("vault-01")
	require.NoError(t, err)

	require.NoError(t, protected.Delete(bg, oskeystore.ServiceProtectedVaultIdentity, "vault-01"))
	require.NoError(t, s.Store("vault-01", idBytes(2)))
	got, err := s.Load("vault-01")
	require.NoError(t, err)
	assert.Equal(t, idBytes(2), got)
}

func TestMacIdentityStore_FailedDeleteStillForgetsTheHeldIdentity(t *testing.T) {
	plain := oskeystoretest.NewFake()
	s, protected := macStore(t, plain)
	require.NoError(t, s.Store("vault-01", idBytes(1)))
	_, err := s.Load("vault-01")
	require.NoError(t, err)

	protected.FailNext("delete", errors.New("boom"))
	require.ErrorContains(t, s.Delete("vault-01"), "boom")
	protected.DenyPrompts(true)
	_, err = s.Load("vault-01")
	require.ErrorIs(t, err, oskeystore.ErrDenied, "the value is read again, not served from memory")
}

func TestMacIdentityStore_WarnsOnceWhenTheOldCopyCannotBeRemoved(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&lockedWriter{&mu, &buf}, nil)))
	legacyKeptWarned = sync.Once{}
	t.Cleanup(func() { slog.SetDefault(prev); legacyKeptWarned = sync.Once{} })

	plain := oskeystoretest.NewFake()
	setItem(t, plain, oskeystore.ServiceVaultIdentity, "vault-01", idText(9))
	setItem(t, plain, oskeystore.ServiceVaultIdentity, "vault-02", idText(8))
	s, _ := macStore(t, plain)
	plain.FailNext("delete", errors.New("locked"))
	plain.FailNext("delete", errors.New("locked"))

	got, err := s.Load("vault-01")
	require.NoError(t, err)
	assert.Equal(t, idBytes(9), got)
	_, err = s.Load("vault-02")
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 1, bytes.Count(buf.Bytes(), []byte("still in the keychain")), buf.String())
	assert.NotContains(t, buf.String(), idText(9))
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func acceptAnyIdentity(string, []byte) error { return nil }

func TestProtectVaultIdentitiesChecksTheValueBeforeReprotectingIt(t *testing.T) {
	item := protectedAccount
	var gotAccount string
	var gotIdentity []byte
	check := func(account string, identity []byte) error {
		gotAccount, gotIdentity = account, append([]byte(nil), identity...)
		return nil
	}
	plain := oskeystoretest.NewFake()
	protected := useKeystore(t, plain)
	require.NoError(t, protected.Set(bg, item.Service, item.Account, []byte(idText(7))))
	protected.SetProtection(item, oskeystore.ProtectionWeakened)

	done, removed, err := ProtectVaultIdentities(bg, check)
	require.NoError(t, err)
	assert.Equal(t, 1, done)
	assert.Empty(t, removed)
	assert.Equal(t, item.Account, gotAccount)
	assert.Equal(t, idBytes(7), gotIdentity)
	p, err := oskeystore.ProtectionOf(bg, plain, item)
	require.NoError(t, err)
	assert.Equal(t, oskeystore.ProtectionPasswordOnRead, p)
	got, err := protected.Get(bg, item.Service, item.Account)
	require.NoError(t, err)
	assert.Equal(t, idText(7), string(got), "the verified value is kept")
}

func TestProtectVaultIdentitiesDeletesAnItemItCannotVerify(t *testing.T) {
	planted := idText(9)
	rejects := func(msg string) IdentityCheck {
		return func(string, []byte) error { return errors.New(msg) }
	}
	cases := map[string]struct {
		value   string
		foreign bool
		check   IdentityCheck
		reason  string
	}{
		"value does not open the keyring": {value: planted, check: rejects("its value does not open the vault keyring"), reason: "does not open the vault keyring"},
		"no keyring names the account":    {value: planted, check: rejects("no vault keyring refers to this account"), reason: "no vault keyring refers to this account"},
		"another program created it": {value: planted, foreign: true, reason: "cannot be read without a prompt",
			check: func(string, []byte) error { t.Fatal("an unreadable value was checked"); return nil }},
		"not a vault identity": {value: "not-hex", check: func(string, []byte) error { return nil }, reason: "not a vault identity"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			plain := oskeystoretest.NewFake()
			protected := useKeystore(t, plain)
			require.NoError(t, protected.Set(bg, protectedAccount.Service, protectedAccount.Account, []byte(tc.value)))
			protected.SetProtection(protectedAccount, oskeystore.ProtectionWeakened)
			if tc.foreign {
				protected.Foreign(protectedAccount)
			}

			done, removed, err := ProtectVaultIdentities(bg, tc.check)
			require.NoError(t, err)
			assert.Zero(t, done)
			require.Len(t, removed, 1)
			assert.Equal(t, protectedAccount.Account, removed[0].Account)
			assert.Contains(t, removed[0].Reason, tc.reason)
			assert.NotContains(t, removed[0].Reason, tc.value)
			_, err = plain.Get(bg, protectedAccount.Service, protectedAccount.Account)
			assert.ErrorIs(t, err, oskeystore.ErrNotFound, "the unverified item is gone and was not re-protected")
		})
	}
}

func TestProtectVaultIdentitiesNeedsACheck(t *testing.T) {
	useKeystore(t, oskeystoretest.NewFake())
	_, _, err := ProtectVaultIdentities(bg, nil)
	require.Error(t, err)
}

// A test of this package must never reach the runner's keychain, even where the macOS keychain tests are enabled.
func TestOSKeystoreOpenersRefuseUnderTests(t *testing.T) {
	t.Setenv("KEYLATCH_TEST_MACOS_KEYCHAIN", "1")
	t.Setenv("KEYLATCH_TEST_OS_KEYSTORE", "")
	_, err := oskeystore.Default()
	require.ErrorIs(t, err, oskeystore.ErrUnavailable)
	assert.ErrorContains(t, err, "tests must not reach the OS keychain")
	_, err = oskeystore.PasswordPromptStore()
	require.ErrorIs(t, err, oskeystore.ErrUnavailable)
	_, err = oskeystore.DataProtectionLegacy().Get(bg, oskeystore.LegacyServiceVaultKEK, "vault-0000000000000000")
	require.ErrorIs(t, err, oskeystore.ErrNotFound)
}
