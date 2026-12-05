//go:build unix

package brokerd

import (
	"context"
	"io/fs"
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

func stateOf(t *testing.T, h *harness, path string) secretState {
	t.Helper()
	ctx := context.Background()
	p, err := h.srv.partition(ctx, 1000)
	require.NoError(t, err)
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

func TestSecretSetWritesNothingWhenItsIntentCannotBeRecorded(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	setSecret(t, h, 1000, "svc/key", "one")
	before := stateOf(t, h, "svc/key")
	req := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "svc/key", Value: []byte("two")})
	sw.failNth(1)
	requireUnavailable(t, "secret.set", h.send(t, 1000, req))
	assert.Equal(t, before, stateOf(t, h, "svc/key"))

	req = h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "svc/new", Value: []byte("v")})
	sw.failNth(1)
	requireUnavailable(t, "secret.set", h.send(t, 1000, req))
	assert.False(t, stateOf(t, h, "svc/new").found)
}

func TestSecretSetIsRolledBackWhenItsOutcomeCannotBeRecorded(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	setSecret(t, h, 1000, "svc/key", "one")
	at := time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC)
	exp := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretExpiry, Path: "svc/key", ExpiresAt: &at})
	require.True(t, h.send(t, 1000, exp).OK)
	before := stateOf(t, h, "svc/key")
	require.Equal(t, 1, before.version)
	require.NotNil(t, before.expires)

	req := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "svc/key", Value: []byte("two")})
	sw.failNth(2)
	requireUnavailable(t, "secret.set", h.send(t, 1000, req))
	assert.Equal(t, before, stateOf(t, h, "svc/key"))
	// The first set and the expiry are on record twice each; the failed set only by its intent.
	assert.Equal(t, 5, h.rec.count(audit.ActionSet))

	// A secret that is new is removed, history included.
	req = h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "svc/new", Value: []byte("v")})
	sw.failNth(2)
	requireUnavailable(t, "secret.set", h.send(t, 1000, req))
	assert.Equal(t, secretState{history: before.history}, stateOf(t, h, "svc/new"))

	// The next set still lands as the next version.
	setSecret(t, h, 1000, "svc/key", "three")
	assert.Equal(t, 2, stateOf(t, h, "svc/key").version)
}

func TestSecretExpiryWritesNothingWhenItsIntentCannotBeRecorded(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	setSecret(t, h, 1000, "svc/key", "one")
	before := stateOf(t, h, "svc/key")
	at := time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC)
	req := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretExpiry, Path: "svc/key", ExpiresAt: &at})
	sw.failNth(1)
	requireUnavailable(t, "secret.expiry", h.send(t, 1000, req))
	assert.Equal(t, before, stateOf(t, h, "svc/key"))
}

func TestSecretExpiryIsRolledBackWhenItsOutcomeCannotBeRecorded(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	setSecret(t, h, 1000, "svc/key", "one")
	first := time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC)
	second := first.Add(48 * time.Hour)

	// From no expiry back to none.
	before := stateOf(t, h, "svc/key")
	req := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretExpiry, Path: "svc/key", ExpiresAt: &first})
	sw.failNth(2)
	requireUnavailable(t, "secret.expiry", h.send(t, 1000, req))
	assert.Equal(t, before, stateOf(t, h, "svc/key"))

	// From one date back to the earlier one.
	req = h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretExpiry, Path: "svc/key", ExpiresAt: &first})
	require.True(t, h.send(t, 1000, req).OK)
	before = stateOf(t, h, "svc/key")
	require.NotNil(t, before.expires)
	req = h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretExpiry, Path: "svc/key", ExpiresAt: &second})
	sw.failNth(2)
	requireUnavailable(t, "secret.expiry", h.send(t, 1000, req))
	assert.Equal(t, before, stateOf(t, h, "svc/key"))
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
			sw.failNth(1)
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
			sw.failNth(2)
			resp := h.send(t, 1000, req)
			requireUnavailable(t, string(op), resp)
			assert.Empty(t, resp.MACs)
			assert.Equal(t, before, stateOf(t, h, "svc/old"))
			assert.Equal(t, secretState{history: before.history}, stateOf(t, h, "svc/fresh"))
		})
	}
}
