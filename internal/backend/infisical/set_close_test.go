package infisical_test

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/infisical"
)

func TestInfisicalSet_UpdatesAnExistingSecret(t *testing.T) {
	secrets := map[string]string{"K": "old"}
	b := openTestBackend(t, secrets)
	ctx := context.Background()

	require.NoError(t, b.Set(ctx, "K", []byte("new"), backend.Meta{}))
	got, _, err := b.Get(ctx, "K")
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
}

func TestInfisicalSet_PatchesFirstThenCreatesOnNotFound(t *testing.T) {
	var methods []string
	srv := bkinServe(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusCreated)
	})
	require.NoError(t, bkinOpen(t, srv.URL).Set(context.Background(), "K", []byte("v"), backend.Meta{}))
	assert.Equal(t, []string{http.MethodPatch, http.MethodPost}, methods)
}

func TestInfisicalSet_DoesNotCreateWhenPatchIsRefused(t *testing.T) {
	var posts atomic.Int32
	srv := bkinServe(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
	})
	err := bkinOpen(t, srv.URL).Set(context.Background(), "K", []byte("v"), backend.Meta{})
	require.ErrorIs(t, err, infisical.ErrForbidden)
	assert.Zero(t, posts.Load())
}

func TestInfisical_ForbiddenAndRateLimitedAreTyped(t *testing.T) {
	for _, tc := range []struct {
		code int
		want error
	}{
		{http.StatusForbidden, infisical.ErrForbidden},
		{http.StatusTooManyRequests, infisical.ErrRateLimited},
	} {
		srv := bkinServe(t, bkinStatus(tc.code))
		b := bkinOpen(t, srv.URL)
		ctx := context.Background()

		_, _, err := b.Get(ctx, "K")
		require.ErrorIs(t, err, tc.want)
		assert.NotErrorIs(t, err, backend.ErrNotFound)

		_, err = b.List(ctx, "")
		require.ErrorIs(t, err, tc.want)

		require.ErrorIs(t, b.Delete(ctx, "K"), tc.want)
		assert.NotErrorIs(t, b.Delete(ctx, "K"), backend.ErrNotFound)

		require.ErrorIs(t, b.Set(ctx, "K", []byte("v"), backend.Meta{}), tc.want)
	}
}

func TestInfisicalClose_RefusesFurtherUseAndNeverRelogsIn(t *testing.T) {
	var logins atomic.Int32
	srv := bkinServe(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"secret":{"secretValue":"x"}}`))
	})
	counting := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == bkinLoginPath {
			logins.Add(1)
		}
		counting.ServeHTTP(w, r)
	})
	b := bkinOpen(t, srv.URL)
	ctx := context.Background()

	_, _, err := b.Get(ctx, "K")
	require.NoError(t, err)
	require.NoError(t, b.Close())
	require.NoError(t, b.Close())

	_, _, err = b.Get(ctx, "K")
	require.ErrorIs(t, err, infisical.ErrClosed)
	assert.Equal(t, int32(1), logins.Load())
}

func TestInfisicalOpen_RefusesPlainHTTPToARemoteHost(t *testing.T) {
	_, err := infisical.Open(infisical.Options{BaseURL: "http://infisical.example", ClientID: "c", ClientSecret: bkinClientSecret()})
	require.ErrorIs(t, err, backend.ErrInsecureEndpoint)
	assert.False(t, strings.Contains(err.Error(), bkinClientSecret()))
}
