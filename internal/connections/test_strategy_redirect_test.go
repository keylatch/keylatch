package connections

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithoutCrossHostRedirects(t *testing.T) {
	var elsewhereHit bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhereHit = true
		assert.Empty(t, r.Header.Get("Authorization"), "the header must not follow the redirect")
	}))
	t.Cleanup(elsewhere.Close)
	same := http.NewServeMux()
	origin := httptest.NewServer(same)
	t.Cleanup(origin.Close)
	same.HandleFunc("/away", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, elsewhere.URL, http.StatusFound) })
	same.HandleFunc("/near", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusFound) })
	same.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	client := withoutCrossHostRedirects(&http.Client{})

	get := func(path string) *http.Response {
		req, err := http.NewRequest(http.MethodGet, origin.URL+path, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer test")
		resp, err := client.Do(req)
		require.NoError(t, err)
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	assert.Equal(t, http.StatusFound, get("/away").StatusCode, "a redirect to another host is not followed")
	assert.False(t, elsewhereHit)
	assert.Equal(t, http.StatusOK, get("/near").StatusCode, "a redirect within the host is followed")
}
