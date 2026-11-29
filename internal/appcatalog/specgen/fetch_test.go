package specgen

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCachedFetcherDownloadsOnceThenServesCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"swagger":"2.0"}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	fetch := CachedFetcher(dir, srv.Client())
	for i := 0; i < 2; i++ {
		got, err := fetch(context.Background(), "acme.com:v1", srv.URL)
		if err != nil || string(got) != `{"swagger":"2.0"}` {
			t.Fatalf("fetch %d = %q, %v", i, got, err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("server hit %d times, want 1", hits.Load())
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".spec-*"))
	if len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestCacheFileName(t *testing.T) {
	tests := []struct{ key, want string }{
		{"acme.com", "acme.com.json"},
		{"acme.com:v1", "acme.com%3Av1.json"},
		{"a/b", "a%2Fb.json"},
		{`a<b>c"d\e|f?g*h`, "a%3Cb%3Ec%22d%5Ce%7Cf%3Fg%2Ah.json"},
		{"100%", "100%25.json"},
		{"x@y+z=1", "x@y+z=1.json"},
	}
	for _, tt := range tests {
		if got := cacheFileName(tt.key); got != tt.want {
			t.Errorf("cacheFileName(%q) = %q, want %q", tt.key, got, tt.want)
		}
		if strings.ContainsAny(cacheFileName(tt.key), windowsReserved) {
			t.Errorf("cacheFileName(%q) contains a Windows-reserved character", tt.key)
		}
	}
}

func TestCachedFetcherDefaultClient(t *testing.T) {
	if got := orDefaultClient(nil).Timeout; got != defaultTimeout {
		t.Fatalf("default timeout = %v, want %v", got, defaultTimeout)
	}
	custom := &http.Client{Timeout: time.Second}
	if orDefaultClient(custom) != custom {
		t.Fatal("custom client replaced")
	}
}

func TestDownloadRetriesOnce(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	got, err := download(context.Background(), srv.Client(), srv.URL)
	if err != nil || string(got) != "ok" || hits.Load() != 2 {
		t.Fatalf("got %q, %v after %d hits", got, err, hits.Load())
	}
}

func TestDownloadFailures(t *testing.T) {
	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), maxSpecBytes+1))
	}))
	defer big.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	tests := []struct {
		name, url, want string
	}{
		{"status", notFound.URL, "404"},
		{"too large", big.URL, "larger than"},
		{"connection refused", closedURL, "connect"},
		{"bad url", "http://\x7f", "invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := download(context.Background(), client, tt.url)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestCachedFetcherWriteFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()

	fetch := CachedFetcher(filepath.Join(t.TempDir(), "missing"), srv.Client())
	if _, err := fetch(context.Background(), "k", srv.URL); err == nil {
		t.Fatal("expected an error when the cache directory is missing")
	}
}

func TestCachedFetcherRenameFailureRemovesTemp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	// A non-empty directory squats on the cache file name, so the rename fails.
	target := filepath.Join(dir, "k.json")
	if err := os.MkdirAll(filepath.Join(target, "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	// ReadFile on a directory fails, so the fetcher falls through to download.
	_, err := CachedFetcher(dir, srv.Client())(context.Background(), "k", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "rename") {
		t.Fatalf("err = %v, want it to contain the rename error", err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".spec-*"))
	if len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestRemoveTemp(t *testing.T) {
	if err := removeTemp(filepath.Join(t.TempDir(), "gone")); err != nil {
		t.Fatalf("missing file: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.MkdirAll(filepath.Join(dir, "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := removeTemp(dir); err == nil {
		t.Fatal("expected an error removing a non-empty directory")
	}
}
