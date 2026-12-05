package infisical

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func allZero(p []byte) bool {
	for _, c := range p {
		if c != 0 {
			return false
		}
	}
	return true
}

func tokenServer(t *testing.T, rejectFirst bool) *httptest.Server {
	t.Helper()
	var logins, calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/universal-auth/login" {
			n := logins.Add(1)
			_, _ = w.Write([]byte(`{"accessToken":"token-` + string(rune('0'+n)) + `-abcdefghijkl"}`))
			return
		}
		if rejectFirst && calls.Add(1) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"secret":{"secretValue":"x"}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCachedTokenIsZeroAfterClose(t *testing.T) {
	b, err := Open(Options{BaseURL: tokenServer(t, false).URL, ClientID: "c", ClientSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Get(context.Background(), "K"); err != nil {
		t.Fatal(err)
	}
	cached := b.accessToken
	if len(cached) == 0 || allZero(cached) {
		t.Fatal("no token cached after a request")
	}
	_ = b.Close()
	if !allZero(cached) {
		t.Fatal("cached token bytes not zeroed by Close")
	}
	if b.accessToken != nil {
		t.Fatal("token reference kept after Close")
	}
}

func TestCachedTokenIsZeroAfterRefresh(t *testing.T) {
	b, err := Open(Options{BaseURL: tokenServer(t, true).URL, ClientID: "c", ClientSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ensureToken(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := b.accessToken
	if _, _, err := b.Get(context.Background(), "K"); err != nil {
		t.Fatal(err)
	}
	if !allZero(first) {
		t.Fatal("replaced token bytes not zeroed by the refresh")
	}
	if len(b.accessToken) == 0 || allZero(b.accessToken) {
		t.Fatal("no fresh token after the refresh")
	}
}
