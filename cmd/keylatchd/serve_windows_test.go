package main

import (
	"context"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/paths"
)

// TestDaemonAndClientAgreeOnThePipe starts the daemon's serve path on the
// default control pipe and checks that the client resolves and reaches it.
func TestDaemonAndClientAgreeOnThePipe(t *testing.T) {
	lookup := func(string) string { return "" }
	path := paths.ControlSocket(lookup)
	if !strings.HasPrefix(path, `\\.\pipe\`) {
		t.Fatalf("default control socket %q is not a pipe", path)
	}
	ln, err := listenControl(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveControl(ctx, control.NewServer(control.Config{}), ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serveControl = %v", err)
		}
	})
	c, err := control.NewClient(lookup)
	if err != nil {
		t.Fatalf("client could not reach the daemon: %v", err)
	}
	if c.Socket() != path {
		t.Fatalf("client socket %q, daemon %q", c.Socket(), path)
	}
	if _, err := listenControl(`C:\not-a-pipe`); err == nil {
		t.Fatal("a filesystem path was accepted as the control socket")
	}
}

// TestAgentSocketsDefaultOffOnWindows: with the key service available, the unset
// ssh-agent and gpg-agent sockets must not become AF_UNIX listeners on pipe paths.
func TestAgentSocketsDefaultOffOnWindows(t *testing.T) {
	if ssh, gpg := agentDefaults("", ""); ssh != "off" || gpg != "off" {
		t.Fatalf("defaults = %q, %q; want off", ssh, gpg)
	}
	if ssh, gpg := agentDefaults(`C:\a`, `C:\b`); ssh != `C:\a` || gpg != `C:\b` {
		t.Fatalf("explicit sockets changed: %q, %q", ssh, gpg)
	}
}

func TestContainedStateDirIsARealDirectory(t *testing.T) {
	dir := containedStateDir(`\\.\pipe\keylatch-S-1-5-21-1-control`)
	if strings.HasPrefix(dir, `\\.\pipe`) {
		t.Fatalf("contained state dir %q is inside the pipe namespace", dir)
	}
}
