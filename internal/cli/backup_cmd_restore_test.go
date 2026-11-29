package cli

import (
	"context"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDispatchedStoreSetGetListDelete(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	s := newDispatchedStore(f.cfg, f.env)
	ctx := context.Background()
	p := "default/ai/openrouter/token"
	require.NoError(t, s.Set(ctx, p, []byte("v1"), backend.Meta{}))
	got, _, err := s.Get(ctx, p)
	require.NoError(t, err)
	assert.Equal(t, "v1", string(got))
	entries, err := s.List(ctx, "default/ai/")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.NoError(t, s.Delete(ctx, p))
	_, _, err = s.Get(ctx, p)
	assert.ErrorIs(t, err, backend.ErrNotFound)
}

func TestDispatchedStoreBackendUnavailable(t *testing.T) {
	f := caNewEnv(t)
	s := newDispatchedStore(f.cfg, f.env)
	ctx := context.Background()
	_, _, err := s.Get(ctx, "a/b/c/d")
	assert.ErrorIs(t, err, backend.ErrBootstrapRequired)
	assert.ErrorIs(t, s.Set(ctx, "a/b/c/d", []byte("v"), backend.Meta{}), backend.ErrBootstrapRequired)
	_, err = s.List(ctx, "")
	assert.ErrorIs(t, err, backend.ErrBootstrapRequired)
	assert.ErrorIs(t, s.Delete(ctx, "a/b/c/d"), backend.ErrBootstrapRequired)
}
