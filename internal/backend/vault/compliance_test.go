package vault_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/vault"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// kvFake is a folder-aware KV v2 server shaped like Vault's: LIST returns one
// level with folders suffixed "/", a soft-deleted secret answers 404 on read,
// and every request must carry the token.
type kvFake struct {
	mu   sync.Mutex
	data map[string]string
	ver  map[string]int
}

func newKVFake(t *testing.T) *httptest.Server {
	t.Helper()
	bkVaultHermetic(t)
	f := &kvFake{data: map[string]string{}, ver: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return srv
}

func (f *kvFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != "root" {
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch p := r.URL.Path; {
	case strings.HasPrefix(p, "/v1/secret/data/"):
		key := strings.TrimPrefix(p, "/v1/secret/data/")
		switch r.Method {
		case http.MethodGet:
			v, ok := f.data[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"errors":[]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"data": map[string]any{"value": v}, "metadata": map[string]any{"version": f.ver[key]},
			}})
		case http.MethodPut, http.MethodPost:
			var body struct {
				Data map[string]any `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			v, _ := body.Data["value"].(string)
			f.data[key] = v
			f.ver[key]++
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"version": f.ver[key]}})
		case http.MethodDelete:
			delete(f.data, key)
			w.WriteHeader(http.StatusNoContent)
		}
	case strings.HasPrefix(p, "/v1/secret/metadata"):
		dir := strings.Trim(strings.TrimPrefix(p, "/v1/secret/metadata"), "/")
		seen := map[string]bool{}
		for k := range f.data {
			rest := k
			if dir != "" {
				if !strings.HasPrefix(k, dir+"/") {
					continue
				}
				rest = strings.TrimPrefix(k, dir+"/")
			}
			if i := strings.Index(rest, "/"); i >= 0 {
				seen[rest[:i+1]] = true
			} else {
				seen[rest] = true
			}
		}
		if len(seen) == 0 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[]}`))
			return
		}
		keys := make([]string, 0, len(seen))
		for k := range seen {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": keys}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestCompliance(t *testing.T) {
	srv := newKVFake(t)
	open := func() backend.Backend {
		b, err := vault.Open(vault.Options{Address: srv.URL, Token: "root", HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	backendtest.RunBackendComplianceTests(t, open)

	t.Setenv("KEYLATCH_E2E_VAULTFAKE_ADDR", srv.URL)
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:   "vaultfake",
		Env:  []string{"KEYLATCH_E2E_VAULTFAKE_ADDR"},
		Open: func(*testing.T) backend.Backend { return open() },
	})
}
