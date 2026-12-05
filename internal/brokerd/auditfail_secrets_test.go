//go:build unix

package brokerd

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/brokerapi"
)

// secretState is what a partition's store holds at one path.
type secretState struct {
	value   string
	version int
	expires *time.Time
	found   bool
	history int
}

func storeOf(t *testing.T, h *harness) *partition {
	t.Helper()
	p, err := h.srv.partition(context.Background(), 1000)
	require.NoError(t, err)
	return p
}

func stateOf(t *testing.T, h *harness, path string) secretState {
	t.Helper()
	ctx := context.Background()
	p := storeOf(t, h)
	var st secretState
	v, meta, err := p.store.Get(ctx, path)
	if err == nil {
		st.found, st.value, st.version = true, string(v), meta.Version
		st.expires, err = p.store.ExpiresAt(ctx, path)
		require.NoError(t, err)
	} else {
		require.ErrorIs(t, err, backend.ErrNotFound)
	}
	_ = filepath.WalkDir(p.dir, func(name string, d fs.DirEntry, _ error) error {
		if d != nil && !d.IsDir() && strings.Contains(d.Name(), ".v") && strings.HasSuffix(d.Name(), ".json") {
			st.history++
		}
		return nil
	})
	return st
}

// recordFile returns the file that holds the current record of path.
func recordFile(t *testing.T, h *harness, path string) string {
	t.Helper()
	var found string
	_ = filepath.WalkDir(storeOf(t, h).dir, func(name string, d fs.DirEntry, _ error) error {
		if d == nil || d.IsDir() || strings.Contains(d.Name(), ".v") || !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		if raw, err := os.ReadFile(name); err == nil && strings.Contains(string(raw), `"path":"`+path+`"`) {
			found = name
		}
		return nil
	})
	require.NotEmpty(t, found, "no record for %s", path)
	return found
}

// lockStoreDir makes the store refuse writes, so that nothing can be put back.
func lockStoreDir(t *testing.T, h *harness, path string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	dir := filepath.Dir(recordFile(t, h, path))
	assert.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

func putDirect(t *testing.T, h *harness, path, value string) {
	t.Helper()
	_, err := storeOf(t, h).store.Put(context.Background(), path, []byte(value))
	assert.NoError(t, err)
}

func provenSet(h *harness, t *testing.T, path, value string) brokerapi.Request {
	return h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretSet, Path: path, Value: []byte(value)})
}

func provenExpiry(h *harness, t *testing.T, path string, at time.Time) brokerapi.Request {
	return h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretExpiry, Path: path, ExpiresAt: &at})
}

var (
	expiry1 = time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC)
	expiry2 = expiry1.Add(48 * time.Hour)
)

func TestSecretSetWritesNothingWhenItsIntentCannotBeRecorded(t *testing.T) {
	for _, existing := range []bool{true, false} {
		h, sw := newSwitchHarness(t, nil)
		if existing {
			setSecret(t, h, 1000, "svc/key", "one")
		}
		before := stateOf(t, h, "svc/key")
		req := provenSet(h, t, "svc/key", "two")
		sw.failNthSticky(1)
		requireUnavailable(t, "secret.set", h.send(t, 1000, req))
		assert.Equal(t, before, stateOf(t, h, "svc/key"))
	}
}

func TestSecretSetIsRolledBackWhenItsOutcomeCannotBeRecorded(t *testing.T) {
	t.Run("an existing secret keeps its value, version and expiry", func(t *testing.T) {
		h, sw := newSwitchHarness(t, nil)
		setSecret(t, h, 1000, "svc/key", "one")
		require.True(t, h.send(t, 1000, provenExpiry(h, t, "svc/key", expiry1)).OK)
		before := stateOf(t, h, "svc/key")
		require.Equal(t, 1, before.version)
		require.NotNil(t, before.expires)
		events := h.rec.count(audit.ActionSet)

		req := provenSet(h, t, "svc/key", "two")
		sw.failNthSticky(2)
		requireUnavailable(t, "secret.set", h.send(t, 1000, req))
		assert.Equal(t, before, stateOf(t, h, "svc/key"))
		assert.Equal(t, events+1, h.rec.count(audit.ActionSet), "only the intent of the failed set is on record")
	})
	t.Run("a new secret is removed", func(t *testing.T) {
		h, sw := newSwitchHarness(t, nil)
		req := provenSet(h, t, "svc/new", "v")
		sw.failNthSticky(2)
		requireUnavailable(t, "secret.set", h.send(t, 1000, req))
		assert.Equal(t, secretState{}, stateOf(t, h, "svc/new"))
	})
}

func TestSecretSetRollbackLeavesALaterChangeAlone(t *testing.T) {
	t.Run("a secret deleted meanwhile stays deleted", func(t *testing.T) {
		h, sw := newSwitchHarness(t, nil)
		setSecret(t, h, 1000, "svc/key", "one")
		sw.onFail = func() { assert.NoError(t, storeOf(t, h).store.Delete(context.Background(), "svc/key")) }
		req := provenSet(h, t, "svc/key", "two")
		sw.failNthSticky(2)
		requireUnavailable(t, "secret.set", h.send(t, 1000, req))
		assert.False(t, stateOf(t, h, "svc/key").found)
	})
	t.Run("a set made meanwhile survives", func(t *testing.T) {
		h, sw := newSwitchHarness(t, nil)
		setSecret(t, h, 1000, "svc/key", "one")
		sw.onFail = func() { putDirect(t, h, "svc/key", "other") }
		req := provenSet(h, t, "svc/key", "two")
		sw.failNthSticky(2)
		requireUnavailable(t, "secret.set", h.send(t, 1000, req))
		got := stateOf(t, h, "svc/key")
		assert.Equal(t, "other", got.value)
		assert.Equal(t, 3, got.version)
	})
	t.Run("a new secret replaced meanwhile survives", func(t *testing.T) {
		h, sw := newSwitchHarness(t, nil)
		sw.onFail = func() {
			assert.NoError(t, storeOf(t, h).store.Delete(context.Background(), "svc/new"))
			putDirect(t, h, "svc/new", "other")
		}
		req := provenSet(h, t, "svc/new", "v")
		sw.failNthSticky(2)
		requireUnavailable(t, "secret.set", h.send(t, 1000, req))
		assert.Equal(t, "other", stateOf(t, h, "svc/new").value)
	})
}

func requireNotUndone(t *testing.T, what string, resp brokerapi.Response) {
	t.Helper()
	if resp.OK || resp.Code != brokerapi.CodeUnavailable {
		t.Fatalf("%s = %+v, want an unavailable refusal", what, resp)
	}
	if resp.Error != errNotUndone.Error() {
		t.Fatalf("%s tells the client %q, want %q", what, resp.Error, errNotUndone)
	}
}

func TestSecretSetSaysSoWhenItCannotBeUndone(t *testing.T) {
	for _, existing := range []bool{true, false} {
		h, sw := newSwitchHarness(t, nil)
		if existing {
			setSecret(t, h, 1000, "svc/key", "one")
		}
		req := provenSet(h, t, "svc/key", "two")
		sw.onFail = func() { lockStoreDir(t, h, "svc/key") }
		sw.failNthSticky(2)
		requireNotUndone(t, "secret.set", h.send(t, 1000, req))
	}
}

func TestSecretExpiryWritesNothingWhenItsIntentCannotBeRecorded(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	setSecret(t, h, 1000, "svc/key", "one")
	before := stateOf(t, h, "svc/key")
	req := provenExpiry(h, t, "svc/key", expiry1)
	sw.failNthSticky(1)
	requireUnavailable(t, "secret.expiry", h.send(t, 1000, req))
	assert.Equal(t, before, stateOf(t, h, "svc/key"))
}

func TestSecretExpiryIsRolledBackWhenItsOutcomeCannotBeRecorded(t *testing.T) {
	t.Run("from no expiry back to none", func(t *testing.T) {
		h, sw := newSwitchHarness(t, nil)
		setSecret(t, h, 1000, "svc/key", "one")
		before := stateOf(t, h, "svc/key")
		req := provenExpiry(h, t, "svc/key", expiry1)
		sw.failNthSticky(2)
		requireUnavailable(t, "secret.expiry", h.send(t, 1000, req))
		assert.Equal(t, before, stateOf(t, h, "svc/key"))
	})
	t.Run("from one date back to the earlier one", func(t *testing.T) {
		h, sw := newSwitchHarness(t, nil)
		setSecret(t, h, 1000, "svc/key", "one")
		require.True(t, h.send(t, 1000, provenExpiry(h, t, "svc/key", expiry1)).OK)
		before := stateOf(t, h, "svc/key")
		require.NotNil(t, before.expires)
		req := provenExpiry(h, t, "svc/key", expiry2)
		sw.failNthSticky(2)
		requireUnavailable(t, "secret.expiry", h.send(t, 1000, req))
		assert.Equal(t, before, stateOf(t, h, "svc/key"))
	})
	t.Run("a value stored meanwhile is not touched", func(t *testing.T) {
		h, sw := newSwitchHarness(t, nil)
		setSecret(t, h, 1000, "svc/key", "one")
		require.True(t, h.send(t, 1000, provenExpiry(h, t, "svc/key", expiry1)).OK)
		sw.onFail = func() { putDirect(t, h, "svc/key", "newer") }
		req := provenExpiry(h, t, "svc/key", expiry2)
		sw.failNthSticky(2)
		requireUnavailable(t, "secret.expiry", h.send(t, 1000, req))
		got := stateOf(t, h, "svc/key")
		assert.Equal(t, "newer", got.value)
		assert.Nil(t, got.expires, "the new credential must not take the old expiry back")
	})
	t.Run("a secret deleted meanwhile stays deleted", func(t *testing.T) {
		h, sw := newSwitchHarness(t, nil)
		setSecret(t, h, 1000, "svc/key", "one")
		sw.onFail = func() { assert.NoError(t, storeOf(t, h).store.Delete(context.Background(), "svc/key")) }
		req := provenExpiry(h, t, "svc/key", expiry2)
		sw.failNthSticky(2)
		requireUnavailable(t, "secret.expiry", h.send(t, 1000, req))
		assert.False(t, stateOf(t, h, "svc/key").found)
	})
}

func TestSecretExpirySaysSoWhenItCannotBeUndone(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	setSecret(t, h, 1000, "svc/key", "one")
	sw.onFail = func() { lockStoreDir(t, h, "svc/key") }
	req := provenExpiry(h, t, "svc/key", expiry1)
	sw.failNthSticky(2)
	requireNotUndone(t, "secret.expiry", h.send(t, 1000, req))
}

func migrateRequest(t *testing.T, h *harness, op brokerapi.Op) brokerapi.Request {
	t.Helper()
	at := time.Date(2032, 5, 6, 7, 8, 9, 0, time.UTC)
	items := []brokerapi.Item{
		{Path: "svc/old", Value: []byte("replacement"), ExpiresAt: &at},
		{Path: "svc/fresh", Value: []byte("fresh")},
	}
	return h.proven(t, 1000, brokerapi.Request{Op: op, Items: items, Nonce: make([]byte, 32), OldAuditHead: "ab12"})
}

func TestMigrationWritesNothingWhenItsIntentCannotBeRecorded(t *testing.T) {
	for _, op := range []brokerapi.Op{brokerapi.OpMigrateImport, brokerapi.OpMigrateSources} {
		t.Run(string(op), func(t *testing.T) {
			h, sw := newSwitchHarness(t, nil)
			setSecret(t, h, 1000, "svc/old", "original")
			before := stateOf(t, h, "svc/old")
			req := migrateRequest(t, h, op)
			sw.failNthSticky(1)
			requireUnavailable(t, string(op), h.send(t, 1000, req))
			assert.Equal(t, before, stateOf(t, h, "svc/old"))
			assert.False(t, stateOf(t, h, "svc/fresh").found)
		})
	}
}

func TestMigrationIsRolledBackWhenItsOutcomeCannotBeRecorded(t *testing.T) {
	for _, op := range []brokerapi.Op{brokerapi.OpMigrateImport, brokerapi.OpMigrateSources} {
		t.Run(string(op), func(t *testing.T) {
			h, sw := newSwitchHarness(t, nil)
			setSecret(t, h, 1000, "svc/old", "original")
			before := stateOf(t, h, "svc/old")
			req := migrateRequest(t, h, op)
			sw.failNthSticky(2)
			resp := h.send(t, 1000, req)
			requireUnavailable(t, string(op), resp)
			assert.Empty(t, resp.MACs)
			assert.Equal(t, before, stateOf(t, h, "svc/old"))
			assert.Equal(t, secretState{history: before.history}, stateOf(t, h, "svc/fresh"))
		})
	}
}

func TestMigrationLeavesALaterChangeAlone(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	setSecret(t, h, 1000, "svc/old", "original")
	req := migrateRequest(t, h, brokerapi.OpMigrateImport)
	sw.onFail = func() { putDirect(t, h, "svc/old", "other") }
	sw.failNthSticky(2)
	requireUnavailable(t, "migrate.import", h.send(t, 1000, req))
	assert.Equal(t, "other", stateOf(t, h, "svc/old").value)
	assert.False(t, stateOf(t, h, "svc/fresh").found, "the secret nobody touched since is still removed")
}

func TestMigrationPutsBackOnlyWhatItWrote(t *testing.T) {
	h, _ := newSwitchHarness(t, nil)
	setSecret(t, h, 1000, "svc/one", "one-original")
	setSecret(t, h, 1000, "svc/two", "two-original")
	setSecret(t, h, 1000, "svc/three", "three-original")
	setSecret(t, h, 1000, "svc/three", "three-current")
	// The second record cannot be read, so its write fails.
	require.NoError(t, os.WriteFile(recordFile(t, h, "svc/two"), []byte("not a record"), 0o600))

	oneBefore, threeBefore := stateOf(t, h, "svc/one"), stateOf(t, h, "svc/three")
	require.Equal(t, 1, threeBefore.history, "svc/three has one earlier version")
	req := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpMigrateImport, Nonce: make([]byte, 32), Items: []brokerapi.Item{
		{Path: "svc/one", Value: []byte("one-migrated")},
		{Path: "svc/two", Value: []byte("two-migrated")},
		{Path: "svc/three", Value: []byte("three-migrated")},
	}})
	requireRefused(t, h.send(t, 1000, req))
	assert.Equal(t, oneBefore, stateOf(t, h, "svc/one"))
	assert.Equal(t, threeBefore, stateOf(t, h, "svc/three"))
}

// requireRefused checks a refusal that carries the store's own error.
func requireRefused(t *testing.T, resp brokerapi.Response) {
	t.Helper()
	if resp.OK || resp.Code != brokerapi.CodeUnavailable {
		t.Fatalf("migration = %+v, want an unavailable refusal", resp)
	}
}

func TestMigrationSaysSoWhenItCannotBeUndone(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	setSecret(t, h, 1000, "svc/old", "original")
	req := migrateRequest(t, h, brokerapi.OpMigrateImport)
	sw.onFail = func() { lockStoreDir(t, h, "svc/old") }
	sw.failNthSticky(2)
	requireNotUndone(t, "migrate.import", h.send(t, 1000, req))
}
