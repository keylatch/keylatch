package kek

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

const openAccount = "vault-01"

// captureLogs collects what the package logs and forgets which warnings were already given.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	var mu sync.Mutex
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&lockedWriter{&mu, &buf}, nil)))
	reset := func() { legacyKeptWarned, moveFailedWarned = sync.Once{}, sync.Once{} }
	reset()
	t.Cleanup(func() { slog.SetDefault(prev); reset() })
	return &buf
}

// oldCopyVault plants idText(9) as an old-format item and returns the store, its fakes and a vault that the
// identity opens.
func oldCopyVault(t *testing.T) (IdentityStore, *oskeystoretest.Fake, *oskeystoretest.Fake, VaultIdentity, []byte, []byte) {
	t.Helper()
	plain := oskeystoretest.NewFake()
	setItem(t, plain, oskeystore.ServiceVaultIdentity, openAccount, idText(9))
	s, protected := macStore(t, plain)
	v, salt, wrapped := openingVault(t, s, openAccount, idBytes(9))
	return s, plain, protected, v, salt, wrapped
}

func oldCopyStays(t *testing.T, plain *oskeystoretest.Fake) {
	t.Helper()
	raw, err := plain.Get(bg, oskeystore.ServiceVaultIdentity, openAccount)
	require.NoError(t, err)
	assert.Equal(t, idText(9), string(raw))
}

func TestConfirmingKEK_ReadBackErrorKeepsTheCreatedItemAndTheOldCopy(t *testing.T) {
	logs := captureLogs(t)
	_, plain, protected, v, salt, wrapped := oldCopyVault(t)
	k, err := v.KEK(salt)
	require.NoError(t, err)
	protected.DenyPrompts(true)

	_, err = k.Unwrap(wrapped)
	require.NoError(t, err)
	assert.NotErrorIs(t, plain.Readable(bg, oskeystore.ServiceProtectedVaultIdentity, openAccount), oskeystore.ErrNotFound, "no delete by name")
	oldCopyStays(t, plain)
	assert.Contains(t, logs.String(), "could not be moved")
	assert.NotContains(t, logs.String(), idText(9))
}

// tamperStore returns altered bytes for the first `altered` reads of the protected item.
type tamperStore struct {
	*oskeystoretest.Fake
	altered int
}

func (s *tamperStore) Get(ctx context.Context, service, account string) ([]byte, error) {
	v, err := s.Fake.Get(ctx, service, account)
	if err == nil && service == oskeystore.ServiceProtectedVaultIdentity && s.altered > 0 {
		s.altered--
		v[0] ^= 1
	}
	return v, err
}

func TestConfirmingKEK_ReadBackMismatchDeletesOnlyWhatWasReadBack(t *testing.T) {
	for name, tc := range map[string]struct {
		altered  int
		wantItem bool
	}{
		"the item still holds the bytes read back": {altered: 2, wantItem: false},
		"the item changed since":                   {altered: 1, wantItem: true},
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			plain := oskeystoretest.NewFake()
			setItem(t, plain, oskeystore.ServiceVaultIdentity, openAccount, idText(9))
			protected := useKeystore(t, plain)
			openPasswordPromptStore = func() (oskeystore.Store, error) { return &tamperStore{Fake: protected, altered: tc.altered}, nil }
			s := newMacIdentityStore()
			v, salt, wrapped := openingVault(t, s, openAccount, idBytes(9))
			k, err := v.KEK(salt)
			require.NoError(t, err)

			_, err = k.Unwrap(wrapped)
			require.NoError(t, err)
			err = plain.Readable(bg, oskeystore.ServiceProtectedVaultIdentity, openAccount)
			if tc.wantItem {
				assert.NotErrorIs(t, err, oskeystore.ErrNotFound)
			} else {
				assert.ErrorIs(t, err, oskeystore.ErrNotFound)
			}
			oldCopyStays(t, plain)
			assert.Contains(t, logs.String(), "differs from the value written")
		})
	}
}

func TestConfirmingKEK_ExistingProtectedItemDecidesAboutTheOldCopy(t *testing.T) {
	t.Run("an equal item lets the old copy go", func(t *testing.T) {
		captureLogs(t)
		_, plain, protected, v, salt, wrapped := oldCopyVault(t)
		k, err := v.KEK(salt)
		require.NoError(t, err)
		require.NoError(t, protected.Set(bg, oskeystore.ServiceProtectedVaultIdentity, openAccount, []byte(idText(9))))

		_, err = k.Unwrap(wrapped)
		require.NoError(t, err)
		_, err = plain.Get(bg, oskeystore.ServiceVaultIdentity, openAccount)
		assert.ErrorIs(t, err, oskeystore.ErrNotFound)
	})
	t.Run("a different item is kept, reported by account and the old copy stays", func(t *testing.T) {
		logs := captureLogs(t)
		_, plain, protected, v, salt, wrapped := oldCopyVault(t)
		k, err := v.KEK(salt)
		require.NoError(t, err)
		require.NoError(t, protected.Set(bg, oskeystore.ServiceProtectedVaultIdentity, openAccount, []byte(idText(2))))

		_, err = k.Unwrap(wrapped)
		require.NoError(t, err)
		oldCopyStays(t, plain)
		got, err := protected.Get(bg, oskeystore.ServiceProtectedVaultIdentity, openAccount)
		require.NoError(t, err)
		assert.Equal(t, idText(2), string(got))
		assert.Contains(t, logs.String(), "differs from the identity that opens the vault")
		assert.Contains(t, logs.String(), openAccount)
		assert.Contains(t, logs.String(), "keylatch doctor")
		assert.NotContains(t, logs.String(), idText(9))
		assert.NotContains(t, logs.String(), idText(2))
	})
	t.Run("an unreadable item warns and keeps the old copy", func(t *testing.T) {
		logs := captureLogs(t)
		_, plain, protected, v, salt, wrapped := oldCopyVault(t)
		k, err := v.KEK(salt)
		require.NoError(t, err)
		require.NoError(t, protected.Set(bg, oskeystore.ServiceProtectedVaultIdentity, openAccount, []byte(idText(9))))
		protected.DenyPrompts(true)

		_, err = k.Unwrap(wrapped)
		require.NoError(t, err)
		oldCopyStays(t, plain)
		assert.Contains(t, logs.String(), "could not be moved")
	})
}

func TestConfirmingKEK_FailedMoveIsNotRetriedByLaterKEKs(t *testing.T) {
	logs := captureLogs(t)
	_, plain, protected, v, salt, wrapped := oldCopyVault(t)
	first, err := v.KEK(salt)
	require.NoError(t, err)
	protected.FailNext("set", errors.New("no default keychain"))
	_, err = first.Unwrap(wrapped)
	require.NoError(t, err)

	reads, prompts := plain.ValueReads(), protected.Prompts()
	for range 3 {
		next, err := v.KEK(salt)
		require.NoError(t, err)
		_, err = next.Unwrap(wrapped)
		require.NoError(t, err)
	}
	assert.Equal(t, reads, plain.ValueReads(), "the old copy is not read again")
	assert.Equal(t, prompts, protected.Prompts())
	assert.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("could not be moved")))
	oldCopyStays(t, plain)
}

func TestConfirmingKEK_ZeroBeforeUnwrapWritesNothing(t *testing.T) {
	_, plain, protected, v, salt, wrapped := oldCopyVault(t)
	k, err := v.KEK(salt)
	require.NoError(t, err)
	ZeroKEK(k)

	_, err = k.Unwrap(wrapped)
	require.ErrorIs(t, err, ErrKEKUnavailable)
	_, err = k.Wrap(idBytes(1))
	require.ErrorIs(t, err, ErrKEKUnavailable)
	held, err := protected.List(bg, oskeystore.ServiceProtectedVaultIdentity)
	require.NoError(t, err)
	assert.Empty(t, held)
	oldCopyStays(t, plain)
}

func TestConfirmingKEK_ConfirmsAfterAFailedTermAndALaterSuccess(t *testing.T) {
	_, plain, _, v, salt, wrapped := oldCopyVault(t)
	k, err := v.KEK(salt)
	require.NoError(t, err)

	_, err = k.Unwrap(bytes.Repeat([]byte{1}, 80))
	require.Error(t, err)
	assert.ErrorIs(t, plain.Readable(bg, oskeystore.ServiceProtectedVaultIdentity, openAccount), oskeystore.ErrNotFound, "a failed term proves nothing")
	_, err = k.Unwrap(wrapped)
	require.NoError(t, err)
	assert.NotErrorIs(t, plain.Readable(bg, oskeystore.ServiceProtectedVaultIdentity, openAccount), oskeystore.ErrNotFound)
}

func TestConfirmingKEK_ConcurrentUnwrapAndZero(t *testing.T) {
	t.Run("two unwraps move once", func(t *testing.T) {
		_, plain, _, v, salt, wrapped := oldCopyVault(t)
		k, err := v.KEK(salt)
		require.NoError(t, err)
		var wg sync.WaitGroup
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, uerr := k.Unwrap(wrapped)
				assert.NoError(t, uerr)
			}()
		}
		wg.Wait()
		assert.NotErrorIs(t, plain.Readable(bg, oskeystore.ServiceProtectedVaultIdentity, openAccount), oskeystore.ErrNotFound)
	})
	t.Run("unwrap racing zero", func(t *testing.T) {
		_, _, _, v, salt, wrapped := oldCopyVault(t)
		k, err := v.KEK(salt)
		require.NoError(t, err)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = k.Unwrap(wrapped) }()
		go func() { defer wg.Done(); ZeroKEK(k) }()
		wg.Wait()
	})
}

func TestVaultIdentity_LoadAndMigrateToKeyringLeaveAnOldCopyUnmoved(t *testing.T) {
	_, plain, protected, v, _, _ := oldCopyVault(t)

	got, err := v.Load()
	require.NoError(t, err)
	assert.Equal(t, idBytes(9), got)

	require.NoError(t, writeFileAtomic(v.Path, idBytes(9)))
	require.NoError(t, os.Chmod(v.Path, 0o600))
	removed, err := v.MigrateToKeyring()
	require.NoError(t, err)
	assert.True(t, removed)

	held, err := protected.List(bg, oskeystore.ServiceProtectedVaultIdentity)
	require.NoError(t, err)
	assert.Empty(t, held, "only opening the vault protects an old copy")
	oldCopyStays(t, plain)
}
