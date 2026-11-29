package opconnect_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/opconnect"
)

func TestOPConnectSet_UpdatesExistingItemAndKeepsOtherKeys(t *testing.T) {
	var put map[string]any
	var creates int
	srv := bkocServe(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			creates++
		case r.Method == http.MethodPut:
			assert.Equal(t, "/v1/vaults/"+bkocVault+"/items/it1", r.URL.Path)
			body, _ := io.ReadAll(r.Body)
			require.NoError(t, json.Unmarshal(body, &put))
		case r.URL.Path == "/v1/vaults/"+bkocVault+"/items":
			_, _ = w.Write([]byte(`[{"id":"it1","title":"db/password"}]`))
		default:
			_, _ = w.Write([]byte(`{"id":"it1","title":"db/password","tags":["keep"],"urls":[{"href":"https://x"}],"vault":{"id":"v1"},"fields":[` +
				`{"id":"u","purpose":"USERNAME","value":"admin","extra":{"k":1}},` +
				`{"id":"p","purpose":"PASSWORD","value":"old","section":{"id":"s"}}]}`))
		}
	})
	require.NoError(t, bkocOpen(t, srv.URL, bkocVault).Set(context.Background(), "db/password", []byte("new"), backend.Meta{}))

	assert.Zero(t, creates)
	assert.Equal(t, []any{"keep"}, put["tags"])
	assert.Equal(t, []any{map[string]any{"href": "https://x"}}, put["urls"])
	assert.Equal(t, map[string]any{"id": "v1"}, put["vault"])
	fields := put["fields"].([]any)
	require.Len(t, fields, 2)
	assert.Equal(t, "admin", fields[0].(map[string]any)["value"])
	assert.Equal(t, map[string]any{"k": float64(1)}, fields[0].(map[string]any)["extra"])
	pw := fields[1].(map[string]any)
	assert.Equal(t, "new", pw["value"])
	assert.Equal(t, map[string]any{"id": "s"}, pw["section"])
}

func TestOPConnectSet_AddsPasswordFieldWhenItemHasNone(t *testing.T) {
	var put struct{ Fields []map[string]any }
	srv := bkocServe(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			require.NoError(t, json.Unmarshal(body, &put))
		case r.URL.Path == "/v1/vaults/"+bkocVault+"/items":
			_, _ = w.Write([]byte(`[{"id":"it1","title":"k"}]`))
		default:
			_, _ = w.Write([]byte(`{"id":"it1","title":"k"}`))
		}
	})
	require.NoError(t, bkocOpen(t, srv.URL, bkocVault).Set(context.Background(), "k", []byte("v"), backend.Meta{}))
	require.Len(t, put.Fields, 1)
	assert.Equal(t, "PASSWORD", put.Fields[0]["purpose"])
	assert.Equal(t, "v", put.Fields[0]["value"])
}

func TestOPConnect_AmbiguousTitleIsAnError(t *testing.T) {
	var writes int
	srv := bkocServe(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes++
		}
		_, _ = w.Write([]byte(`[{"id":"a","title":"k"},{"id":"b","title":"k"}]`))
	})
	b := bkocOpen(t, srv.URL, bkocVault)
	ctx := context.Background()

	_, _, err := b.Get(ctx, "k")
	require.ErrorIs(t, err, opconnect.ErrAmbiguousTitle)
	assert.NotErrorIs(t, err, backend.ErrNotFound)
	require.ErrorIs(t, b.Set(ctx, "k", []byte("v"), backend.Meta{}), opconnect.ErrAmbiguousTitle)
	require.ErrorIs(t, b.Delete(ctx, "k"), opconnect.ErrAmbiguousTitle)
	assert.Zero(t, writes)
}

func TestOPConnectGet_NeverReturnsTheUsername(t *testing.T) {
	srv := bkocServe(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/vaults/"+bkocVault+"/items" {
			_, _ = w.Write([]byte(`[{"id":"it1","title":"k"}]`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"it1","title":"k","fields":[{"purpose":"USERNAME","label":"k","value":"admin"}]}`))
	})
	_, _, err := bkocOpen(t, srv.URL, bkocVault).Get(context.Background(), "k")
	require.ErrorIs(t, err, backend.ErrNotFound)
}

func TestOPConnectOpen_RefusesPlainHTTPToARemoteHost(t *testing.T) {
	_, err := opconnect.Open(opconnect.Options{ConnectURL: "http://connect.example:8080", Token: bkocToken(), VaultID: bkocVault})
	require.ErrorIs(t, err, backend.ErrInsecureEndpoint)
	bkocNoToken(t, err)
}

func TestOPConnect_TitleWithQuoteAndBackslashIsFilteredAndMatched(t *testing.T) {
	const title = `we"ird\name`
	var filters []string
	srv := bkocServe(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/vaults/"+bkocVault+"/items" {
			filters = append(filters, r.URL.Query().Get("filter"))
			assert.Equal(t, title, titleFilter(r))
			_, _ = w.Write([]byte(`[{"id":"it1","title":"we\"ird\\name"},{"id":"it2","title":"other"}]`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"it1","title":"x","fields":[{"purpose":"PASSWORD","value":"v"}]}`))
	})
	got, _, err := bkocOpen(t, srv.URL, bkocVault).Get(context.Background(), title)
	require.NoError(t, err)
	assert.Equal(t, "v", string(got))
	assert.Equal(t, []string{`title eq "we\"ird\\name"`}, filters)
}

func TestOPConnectSet_LabelFallbackSkipsTheUsernameField(t *testing.T) {
	var put struct{ Fields []map[string]any }
	srv := bkocServe(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			require.NoError(t, json.Unmarshal(body, &put))
		case r.URL.Path == "/v1/vaults/"+bkocVault+"/items":
			_, _ = w.Write([]byte(`[{"id":"it1","title":"k"}]`))
		default:
			_, _ = w.Write([]byte(`{"id":"it1","title":"k","fields":[{"purpose":"USERNAME","label":"k","value":"admin"}]}`))
		}
	})
	require.NoError(t, bkocOpen(t, srv.URL, bkocVault).Set(context.Background(), "k", []byte("secret"), backend.Meta{}))
	require.Len(t, put.Fields, 2)
	assert.Equal(t, "admin", put.Fields[0]["value"])
	assert.Equal(t, "PASSWORD", put.Fields[1]["purpose"])
	assert.Equal(t, "secret", put.Fields[1]["value"])
}
