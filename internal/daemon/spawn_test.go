package daemon_test

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gdHoldDaemonPort occupies the fixed keylatchd address with a /health
// handler answering status, or skips when the port is already in use.
func gdHoldDaemonPort(t *testing.T, status int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:7890")
	if err != nil {
		t.Skipf("127.0.0.1:7890 unavailable: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ln)
		close(done)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})
}

func TestIsRunning_ReflectsHealthStatus(t *testing.T) {
	t.Run("healthy", func(t *testing.T) {
		gdHoldDaemonPort(t, http.StatusOK)
		assert.True(t, daemon.IsRunning())
	})
	t.Run("unhealthy", func(t *testing.T) {
		gdHoldDaemonPort(t, http.StatusServiceUnavailable)
		assert.False(t, daemon.IsRunning(), "a non-200 health answer is not a running daemon")
	})
}

func TestPingKeylatchd_MalformedAddr(t *testing.T) {
	assert.False(t, daemon.PingKeylatchd("bad host:%zz"))
}

func TestSendFirstLaunchNotification_NoPanic(t *testing.T) {
	// A fake notifier first on PATH keeps CI from posting a real notification.
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "terminal-notifier"), []byte("#!/bin/sh\nexit 0\n"), 0o755))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	assert.NotPanics(t, daemon.SendFirstLaunchNotification)
}
