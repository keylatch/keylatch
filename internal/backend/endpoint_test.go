package backend

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCheckEndpoint(t *testing.T) {
	for _, ok := range []string{"https://vault.example.com", "http://127.0.0.1:8200", "http://localhost:4566", "http://[::1]:80"} {
		if err := CheckEndpoint(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://vault.example.com", "http://10.0.0.1", "ftp://x", "/relative", "https://u:p@x.example"} {
		err := CheckEndpoint(bad)
		if err == nil {
			t.Errorf("%s accepted", bad)
			continue
		}
		if strings.Contains(err.Error(), "u:p") {
			t.Errorf("%s: user info leaked into %q", bad, err)
		}
	}
	if err := CheckEndpoint("http://remote.example"); !errors.Is(err, ErrInsecureEndpoint) {
		t.Errorf("plain http to a remote host: %v", err)
	}
}

func TestReadLimited(t *testing.T) {
	if _, err := ReadLimited(bytes.NewReader(make([]byte, MaxResponseBytes+1))); err == nil {
		t.Error("oversized body accepted")
	}
	b, err := ReadLimited(strings.NewReader("ok"))
	if err != nil || string(b) != "ok" {
		t.Errorf("ReadLimited = %q, %v", b, err)
	}
}

func TestNewHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var leaked bool
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization") != ""
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer src.Close()
	req, _ := http.NewRequest(http.MethodGet, src.URL, nil)
	req.Header.Set("Authorization", "Bearer t")
	resp, err := NewHTTPClient(5 * time.Second).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || leaked {
		t.Errorf("redirect followed: status %d, leaked %v", resp.StatusCode, leaked)
	}
}
