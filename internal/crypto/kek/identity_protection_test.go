package kek

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

	for account, id := range map[string]byte{"vault-01": 9, "vault-02": 8} {
		v, salt, wrapped := openingVault(t, s, account, idBytes(id))
		k, err := v.KEK(salt)
		require.NoError(t, err)
		_, err = k.Unwrap(wrapped)
		require.NoError(t, err)
	}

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

func rejects(reason string) IdentityCheck {
	return func(string, []byte) error { return RejectedIdentity(reason) }
}

func TestProtectVaultIdentitiesChecksTheValueBeforeReprotectingIt(t *testing.T) {
	item := protectedAccount
	var gotAccount string
	var gotStored []byte
	check := func(account string, stored []byte) error {
		gotAccount, gotStored = account, append([]byte(nil), stored...)
		return nil
	}
	plain := oskeystoretest.NewFake()
	protected := useKeystore(t, plain)
	require.NoError(t, protected.Set(bg, item.Service, item.Account, []byte(idText(7))))
	protected.SetProtection(item, oskeystore.ProtectionWeakened)

	done, report, err := ProtectVaultIdentities(bg, check)
	require.NoError(t, err)
	assert.Equal(t, 1, done)
	assert.Empty(t, report.Removed)
	assert.Empty(t, report.Kept)
	assert.Equal(t, item.Account, gotAccount)
	assert.Equal(t, idText(7), string(gotStored))
	p, err := oskeystore.ProtectionOf(bg, plain, item)
	require.NoError(t, err)
	assert.Equal(t, oskeystore.ProtectionPasswordOnRead, p)
	got, err := protected.Get(bg, item.Service, item.Account)
	require.NoError(t, err)
	assert.Equal(t, idText(7), string(got), "the verified value is kept")
}

func TestProtectVaultIdentitiesDeletesAValueThatDefinitivelyFailsTheKeyring(t *testing.T) {
	for name, value := range map[string]string{"decrypts nothing": idText(9), "malformed": "not-hex"} {
		t.Run(name, func(t *testing.T) {
			plain := oskeystoretest.NewFake()
			protected := useKeystore(t, plain)
			require.NoError(t, protected.Set(bg, protectedAccount.Service, protectedAccount.Account, []byte(value)))
			protected.SetProtection(protectedAccount, oskeystore.ProtectionWeakened)

			done, report, err := ProtectVaultIdentities(bg, rejects("its value does not open the vault keyring"))
			require.NoError(t, err)
			assert.Zero(t, done)
			require.Len(t, report.Removed, 1)
			assert.Equal(t, protectedAccount.Account, report.Removed[0].Account)
			assert.NotContains(t, report.Removed[0].Reason, value)
			assert.Empty(t, report.Kept)
			_, err = plain.Get(bg, protectedAccount.Service, protectedAccount.Account)
			assert.ErrorIs(t, err, oskeystore.ErrNotFound)
		})
	}
}

func TestProtectVaultIdentitiesKeepsWhatItCannotCheck(t *testing.T) {
	boom := errors.New("boom")
	cases := map[string]struct {
		prepare func(*oskeystoretest.Fake)
		check   IdentityCheck
		reason  string
	}{
		"another vault": {check: func(string, []byte) error { return ErrIdentityOfAnotherVault }, reason: "another vault or profile"},
		"keyring open error that is not a decrypt failure": {
			check: func(string, []byte) error { return fmt.Errorf("the vault keyring could not be opened: %w", boom) }, reason: "could not be checked",
		},
		"denied": {
			prepare: func(f *oskeystoretest.Fake) { f.Foreign(protectedAccount) },
			check:   func(string, []byte) error { t.Fatal("an unreadable value was checked"); return nil },
			reason:  "from the macOS login session and approve the prompt",
		},
		"transient read error": {
			prepare: func(f *oskeystoretest.Fake) { f.FailNext("get", boom) },
			check:   func(string, []byte) error { t.Fatal("an unread value was checked"); return nil },
			reason:  "reading it failed",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			plain := oskeystoretest.NewFake()
			protected := useKeystore(t, plain)
			require.NoError(t, protected.Set(bg, protectedAccount.Service, protectedAccount.Account, []byte(idText(9))))
			protected.SetProtection(protectedAccount, oskeystore.ProtectionWeakened)
			if tc.prepare != nil {
				tc.prepare(protected)
			}

			done, report, err := ProtectVaultIdentities(bg, tc.check)
			require.NoError(t, err)
			assert.Zero(t, done)
			assert.Empty(t, report.Removed)
			require.Len(t, report.Kept, 1)
			assert.Equal(t, protectedAccount.Account, report.Kept[0].Account)
			assert.Contains(t, report.Kept[0].Reason, tc.reason)
			protected.ApprovePrompts(true)
			got, err := plain.Get(bg, protectedAccount.Service, protectedAccount.Account)
			require.NoError(t, err, "the item is still there")
			assert.Equal(t, idText(9), string(got))
			p, err := oskeystore.ProtectionOf(bg, plain, protectedAccount)
			require.NoError(t, err)
			assert.Equal(t, oskeystore.ProtectionWeakened, p, "and still not re-protected")
		})
	}
}

func TestProtectVaultIdentitiesDoesNotReportAVanishedItem(t *testing.T) {
	plain := oskeystoretest.NewFake()
	protected := useKeystore(t, plain)
	require.NoError(t, protected.Set(bg, protectedAccount.Service, protectedAccount.Account, []byte(idText(9))))
	protected.SetProtection(protectedAccount, oskeystore.ProtectionWeakened)
	check := func(string, []byte) error {
		require.NoError(t, plain.Delete(bg, protectedAccount.Service, protectedAccount.Account))
		return RejectedIdentity("its value does not open the vault keyring")
	}
	_, report, err := ProtectVaultIdentities(bg, check)
	require.NoError(t, err)
	assert.Empty(t, report.Removed)
}

func TestProtectVaultIdentitiesDeletesOnlyTheValueItChecked(t *testing.T) {
	plain := oskeystoretest.NewFake()
	protected := useKeystore(t, plain)
	require.NoError(t, protected.Set(bg, protectedAccount.Service, protectedAccount.Account, []byte(idText(9))))
	protected.SetProtection(protectedAccount, oskeystore.ProtectionWeakened)
	check := func(string, []byte) error {
		// Another process swaps in a different value while the first one is judged.
		require.NoError(t, plain.Delete(bg, protectedAccount.Service, protectedAccount.Account))
		require.NoError(t, protected.Set(bg, protectedAccount.Service, protectedAccount.Account, []byte(idText(3))))
		protected.SetProtection(protectedAccount, oskeystore.ProtectionWeakened)
		return RejectedIdentity("its value does not open the vault keyring")
	}
	_, report, err := ProtectVaultIdentities(bg, check)
	require.NoError(t, err)
	assert.Empty(t, report.Removed)
	require.Len(t, report.Kept, 1)
	assert.Contains(t, report.Kept[0].Reason, "changed while it was checked")
	got, err := protected.Get(bg, protectedAccount.Service, protectedAccount.Account)
	require.NoError(t, err)
	assert.Equal(t, idText(3), string(got), "the swapped-in value survives")
}

func stage(t *testing.T, f *oskeystoretest.Fake, item oskeystore.Item, value string) {
	t.Helper()
	require.NoError(t, f.Set(bg, oskeystore.ReownService, item.Service+"\n"+item.Account, []byte(value)))
}

func TestProtectVaultIdentitiesChecksAStagedCopyBeforeItBecomesTheItem(t *testing.T) {
	cases := map[string]struct {
		check       IdentityCheck
		wantItem    bool
		wantRemoved bool
		wantKept    bool
	}{
		"accepted":     {check: acceptAnyIdentity, wantItem: true},
		"rejected":     {check: rejects("its value does not open the vault keyring"), wantRemoved: true},
		"inconclusive": {check: func(string, []byte) error { return ErrIdentityOfAnotherVault }, wantKept: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			plain := oskeystoretest.NewFake()
			useKeystore(t, plain)
			stage(t, plain, protectedAccount, idText(9))

			done, report, err := ProtectVaultIdentities(bg, tc.check)
			require.NoError(t, err)
			_, getErr := plain.Get(bg, protectedAccount.Service, protectedAccount.Account)
			assert.Equal(t, tc.wantItem, getErr == nil, "item written")
			assert.Equal(t, tc.wantItem, done == 1)
			assert.Equal(t, tc.wantRemoved, len(report.Removed) == 1)
			assert.Equal(t, tc.wantKept, len(report.Kept) == 1)
			rows, err := plain.List(bg, oskeystore.ReownService)
			require.NoError(t, err)
			assert.Equal(t, tc.wantKept, len(rows) == 1, "only an unchecked staged copy is left in place")
			if tc.wantRemoved {
				assert.NotContains(t, report.Removed[0].Reason, idText(9))
			}
		})
	}
}

func TestProtectVaultIdentitiesChecksAnOldCopyBeforeMovingIt(t *testing.T) {
	const account = "vault-0000000000000009"
	for _, service := range []string{oskeystore.ServiceVaultIdentity, oskeystore.LegacyServiceVaultKEK} {
		cases := map[string]struct {
			check       IdentityCheck
			foreign     bool
			wantMoved   bool
			wantRemoved bool
			wantKept    bool
		}{
			"accepted":     {check: acceptAnyIdentity, wantMoved: true},
			"rejected":     {check: rejects("its value does not open the vault keyring"), wantRemoved: true},
			"inconclusive": {check: func(string, []byte) error { return ErrIdentityOfAnotherVault }, wantKept: true},
			"denied":       {check: func(string, []byte) error { t.Fatal("an unreadable value was checked"); return nil }, foreign: true, wantKept: true},
		}
		for name, tc := range cases {
			t.Run(service+"/"+name, func(t *testing.T) {
				plain := oskeystoretest.NewFake()
				protected := useKeystore(t, plain)
				setItem(t, plain, service, account, idText(9))
				if tc.foreign {
					plain.Foreign(oskeystore.Item{Service: service, Account: account})
				}

				done, report, err := ProtectVaultIdentities(bg, tc.check)
				require.NoError(t, err)
				assert.Equal(t, tc.wantMoved, done == 1)
				_, err = protected.Get(bg, oskeystore.ServiceProtectedVaultIdentity, account)
				assert.Equal(t, tc.wantMoved, err == nil, "protected item written")
				_, err = plain.Get(bg, service, account)
				plain.ApprovePrompts(true)
				assert.Equal(t, !tc.wantMoved && !tc.wantRemoved, err == nil || errors.Is(err, oskeystore.ErrDenied), "old copy kept unless moved or rejected")
				assert.Equal(t, tc.wantRemoved, len(report.Removed) == 1)
				assert.Equal(t, tc.wantKept, len(report.Kept) == 1)
			})
		}
	}
}

func TestMigrateLegacyKeychainChecksAnOldIdentityBeforeMovingIt(t *testing.T) {
	const account = "vault-0000000000000009"
	for name, tc := range map[string]struct {
		check     IdentityCheck
		wantMoved int
		wantLeft  bool
		report    func(IdentityReport) bool
	}{
		"accepted":     {check: acceptAnyIdentity, wantMoved: 1},
		"rejected":     {check: rejects("its value does not open the vault keyring"), report: func(r IdentityReport) bool { return len(r.Removed) == 1 }},
		"inconclusive": {check: func(string, []byte) error { return ErrIdentityOfAnotherVault }, wantLeft: true, report: func(r IdentityReport) bool { return len(r.Kept) == 1 }},
		"no check":     {check: nil, wantLeft: true, report: func(r IdentityReport) bool { return len(r.Kept) == 1 }},
	} {
		t.Run(name, func(t *testing.T) {
			plain := oskeystoretest.NewFake()
			protected := useKeystore(t, plain)
			setItem(t, plain, oskeystore.LegacyServiceVaultKEK, account, idText(9))

			moved, report, err := MigrateLegacyKeychain(bg, plain, tc.check)
			require.NoError(t, err)
			assert.Equal(t, tc.wantMoved, moved)
			if tc.report != nil {
				assert.True(t, tc.report(report), "%+v", report)
			}
			_, err = protected.Get(bg, oskeystore.ServiceProtectedVaultIdentity, account)
			assert.Equal(t, tc.wantMoved == 1, err == nil)
			_, err = plain.Get(bg, oskeystore.LegacyServiceVaultKEK, account)
			assert.Equal(t, tc.wantLeft, err == nil, "old copy kept only when it could not be checked")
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
