//go:build !windows

package gateway

import (
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
)

// A log whose file is a FIFO accepts writes but refuses fsync, which is a real
// fsync failure for the background syncer to hit.
func TestAuditFsyncFailureRefusesNextRequest(t *testing.T) {
	h := scNewHarness(t, nil)

	dir := filepath.Join(t.TempDir(), "audit")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.log")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("no FIFO support: %v", err)
	}
	salt, dek := make([]byte, 32), make([]byte, 32)
	al, err := audit.Open(path, salt, dek)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = al.Close() })
	h.srv.opts.AuditLogger = al

	jwt := h.mint(t, nil)
	if rr := h.post(t, jwt, `{"input":"x"}`); rr.Code != http.StatusOK {
		t.Fatalf("first request = %d %s, want 200", rr.Code, rr.Body.String())
	}

	// The background fsync fails within the interval; the next request is
	// then refused before it reaches the upstream.
	deadline := time.Now().Add(5 * time.Second)
	for al.Ready() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	before := len(h.upstream)
	rr := h.post(t, jwt, `{"input":"x"}`)
	if rr.Code != http.StatusServiceUnavailable || scErrCode(t, rr) != "audit_unavailable" {
		t.Fatalf("request after the fsync failure = %d %s, want 503 audit_unavailable", rr.Code, rr.Body.String())
	}
	if len(h.upstream) != before {
		t.Fatal("the upstream was contacted while the audit log was failed")
	}
}
