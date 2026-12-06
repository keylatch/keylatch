//go:build unix

package brokerd

import (
	"bytes"
	"context"
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerd/keys"
)

// TestRecoveryAfterTheDeviceRootIsLost walks the recovery guide: the root is
// gone, the old keys cannot be opened, a new broker starts on a new root with
// nothing in it, and adopting from a backup brings the secrets back and records
// the link to the old audit chain.
func TestRecoveryAfterTheDeviceRootIsLost(t *testing.T) {
	ctx := context.Background()
	oldRoot := bytes.Repeat([]byte{9}, 48)
	oldKeys := t.TempDir()
	first, err := keys.Open(oldKeys, oldRoot, false)
	require.NoError(t, err)
	oldKeyID := first.KeyID()
	first.Close()

	// A new machine, or a deleted root: the install seals a new one.
	newRoot := make([]byte, 48)
	_, err = rand.Read(newRoot)
	require.NoError(t, err)
	_, err = keys.Open(oldKeys, newRoot, false)
	require.Error(t, err, "the wrapped keys of the old broker do not open under a new root")

	// The keys and state of the old broker are unusable and are set aside; the
	// new broker starts empty.
	fresh, err := keys.Open(filepath.Join(t.TempDir(), "keys"), newRoot, false)
	require.NoError(t, err)
	t.Cleanup(fresh.Close)
	assert.NotEqual(t, oldKeyID, fresh.KeyID(), "a new master key")
	h := newHarness(t, func(c *Config) { c.Keys = fresh })
	p, err := h.srv.partition(ctx, 1000)
	require.NoError(t, err)
	_, _, err = p.store.Get(ctx, "openai/key")
	require.Error(t, err, "the broker-held secrets did not survive the root")

	// Re-adopt from the backup: the in-user install the backup was restored to.
	backup := sampleSource()
	res, err := Adopt(ctx, backup, &userDaemon{t: t, h: h, uid: 1000}, nil)
	require.NoError(t, err)
	assert.Equal(t, 3, res.Secrets)
	assert.Equal(t, 3, res.Verified)
	got, _, err := p.store.Get(ctx, "openai/key")
	require.NoError(t, err)
	assert.Equal(t, "second-value", string(got))

	// The audit chain of the new broker is a new chain; the old one's last hash
	// is recorded in the adoption event as the link.
	var link any
	for _, e := range h.rec.events {
		if e.Action == audit.ActionBrokerAdopt {
			link = e.Extra["old_audit_head"]
		}
	}
	assert.Equal(t, "feedbeef", link)
}
