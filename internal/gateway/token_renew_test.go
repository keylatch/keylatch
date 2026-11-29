package gateway

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/gateway/token"
)

type renewHarness struct {
	srv   *Server
	key   []byte
	store string
}

func newRenewHarness(t *testing.T, sources ...string) *renewHarness {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	opts := ServerOptions{
		SigningKey: append([]byte(nil), key...), TokenStorePath: filepath.Join(dir, "tokens.json"),
		ApprovalsDir: filepath.Join(dir, "approvals"), Env: func(string) string { return "" },
	}
	for _, s := range sources {
		opts.AllowSources = append(opts.AllowSources, netip.MustParsePrefix(s))
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return &renewHarness{srv: srv, key: key, store: opts.TokenStorePath}
}

func (h *renewHarness) mint(t *testing.T, spec token.TokenSpec) string {
	t.Helper()
	spec.SigningKey, spec.StorePath = h.key, h.store
	if spec.Actor == "" {
		spec.Actor = "devbox"
	}
	j, _, err := token.Mint(spec)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func (h *renewHarness) renew(bearer, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+RenewPath, strings.NewReader(body))
	req.RemoteAddr = "10.0.2.15:5000"
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	h.srv.httpSrv.Handler.ServeHTTP(w, req)
	return w
}

func TestRenewEndpoint_IssuesTheSuccessor(t *testing.T) {
	h := newRenewHarness(t)
	old := h.mint(t, token.TokenSpec{Capabilities: []string{"github.mint"}, TTL: time.Hour, RenewUntil: time.Now().Add(48 * time.Hour)})

	w := h.renew(old, `{"overlap_seconds": 0}`)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the reply carries a token and must not be cached")
	}
	var reply RenewReply
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	got, err := token.Verify(reply.Token, nil, h.key, h.store)
	if err != nil || got.Actor != "devbox" || len(got.Capabilities) != 1 || got.Capabilities[0] != "github.mint" {
		t.Fatalf("successor: %+v %v", got, err)
	}
	if _, err := token.Verify(old, nil, h.key, h.store); err == nil {
		t.Fatal("overlap_seconds 0 revokes the old token")
	}
	if w := h.renew(old, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("a revoked token cannot renew: %d", w.Code)
	}
}

func TestRenewEndpoint_Refusals(t *testing.T) {
	h := newRenewHarness(t)
	renewable := h.mint(t, token.TokenSpec{TTL: time.Hour, RenewUntil: time.Now().Add(time.Hour * 2)})
	plain := h.mint(t, token.TokenSpec{TTL: time.Hour})
	cases := []struct {
		name, bearer, body string
		status             int
		code               string
	}{
		{"no token", "", "", http.StatusUnauthorized, "missing_token"},
		{"garbage", "not-a-token", "", http.StatusUnauthorized, "token_invalid"},
		{"not renewable", plain, "", http.StatusForbidden, "not_renewable"},
		{"unknown field", renewable, `{"capabilities":["*"]}`, http.StatusBadRequest, "invalid_request"},
		{"negative overlap", renewable, `{"overlap_seconds":-1}`, http.StatusBadRequest, "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := h.renew(tc.bearer, tc.body)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), `"`+tc.code+`"`) {
				t.Fatalf("got %d %s", w.Code, w.Body.String())
			}
		})
	}
	if w := h.renew(renewable, ""); w.Code != http.StatusOK {
		t.Fatalf("first renewal: %d %s", w.Code, w.Body.String())
	}
	if w := h.renew(renewable, ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "already_renewed") {
		t.Fatalf("a token renews once: %d %s", w.Code, w.Body.String())
	}
}

func TestRenewEndpoint_SourceAllowlistRunsFirst(t *testing.T) {
	h := newRenewHarness(t, "192.168.0.0/24")
	old := h.mint(t, token.TokenSpec{TTL: time.Hour, RenewUntil: time.Now().Add(time.Hour * 2)})
	if w := h.renew(old, ""); w.Code != http.StatusForbidden {
		t.Fatalf("a caller outside allow_source is refused before renewal: %d", w.Code)
	}
	if _, err := token.Verify(old, nil, h.key, h.store); err != nil {
		t.Fatalf("and nothing changed: %v", err)
	}
}
