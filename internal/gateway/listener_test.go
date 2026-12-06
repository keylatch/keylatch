package gateway_test

import (
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

func listenerOptions(t *testing.T, ln net.Listener, bind string) gateway.ServerOptions {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return gateway.ServerOptions{
		Listener:       ln,
		Bind:           bind,
		SigningKey:     key,
		ApprovalsDir:   filepath.Join(dir, "approvals"),
		TokenStorePath: filepath.Join(dir, "tokens.json"),
		Env:            llmcontext.DefaultLookup,
	}
}

// A listener the caller already holds is served as it is: nothing else can take
// its port between choosing it and the server starting.
func TestServerServesTheListenerItIsGiven(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := gateway.New(listenerOptions(t, ln, ""))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + ln.Addr().String() + "/health")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/health = %d, want 200", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve: %v", err)
	}
}

func TestServerRefusesAListenerOnAnotherAddressThanBind(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	if _, err := gateway.New(listenerOptions(t, ln, "127.0.0.1:1")); err == nil {
		t.Fatal("a listener that is not on the bind address must be refused")
	}
}
