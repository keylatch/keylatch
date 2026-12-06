//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

func TestLaunchThroughBroker(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "systemd-run")
	script := "#!/bin/sh\nwhile [ \"$1\" != \"--\" ]; do shift; done\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	prevRun, prevScope := systemdRunPaths, agentScopePath
	systemdRunPaths = []string{fake}
	dump, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skip("no /proc/self/cgroup")
	}
	own := brokerd.ParseCgroup(string(dump))
	agentScopePath = func(int, string) string { return own }
	defer func() { systemdRunPaths, agentScopePath = prevRun, prevScope }()

	f := &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpSessionRegister {
			return brokerapi.Response{OK: true, Session: &brokerapi.SessionInfo{ID: r.Session.ID, Ticket: "ticket-from-the-daemon"}}
		}
		return brokerapi.Response{}
	}}
	useFakeBroker(t, f)

	launch := func(argv ...string) (*cobra.Command, *bytes.Buffer, error) {
		c := &cobra.Command{}
		var out bytes.Buffer
		c.SetOut(&out)
		c.SetErr(&out)
		c.SetIn(strings.NewReader(""))
		c.SetContext(context.Background())
		return c, &out, launchThroughBroker(c, llmcontext.DefaultLookup, argv)
	}

	c, out, err := launch("sh", "-c", "echo ticket=$"+llmcontext.TicketEnv)
	_ = c
	if err != nil || !strings.Contains(out.String(), "ticket=ticket-from-the-daemon") {
		t.Fatalf("launch: %v (%q)", err, out.String())
	}
	if got := f.ops(); len(got) != 2 || got[0] != brokerapi.OpSessionRegister || got[1] != brokerapi.OpSessionEnd {
		t.Fatalf("daemon calls = %v", got)
	}
	reg := f.calls[0].Session
	if len(reg.ID) != 32 || reg.Cgroup != own {
		t.Fatalf("registration = %+v", reg)
	}

	// The harness's exit status is passed through.
	if _, _, err := launch("sh", "-c", "exit 3"); err == nil {
		t.Fatal("a failing harness must fail the launch")
	} else if ce := (*CLIError)(nil); !errors.As(err, &ce) || ce.Code != 3 {
		t.Fatalf("exit status = %v", err)
	}

	// A harness that is not in its registered scope is stopped.
	agentScopePath = func(int, string) string { return "/not/the/scope" }
	if _, _, err := launch("sleep", "30"); err == nil || !strings.Contains(err.Error(), "registered scope") {
		t.Fatalf("a harness outside its scope = %v", err)
	}

	// Refusals from the daemon surface.
	f.handler = func(brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{Code: brokerapi.CodeRefused, Error: "no"}
	}
	if _, _, err := launch("true"); err == nil {
		t.Fatal("a refused registration must fail the launch")
	}
	systemdRunPaths = []string{filepath.Join(dir, "absent")}
	if _, _, err := launch("true"); err == nil || !strings.Contains(err.Error(), "systemd-run") {
		t.Fatalf("no systemd-run = %v", err)
	}
}

func TestConfirmScope(t *testing.T) {
	dump, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skip("no /proc/self/cgroup")
	}
	if err := confirmScope(os.Getpid(), brokerd.ParseCgroup(string(dump))); err != nil {
		t.Fatalf("own scope: %v", err)
	}
	if err := confirmScope(os.Getpid(), "/elsewhere"); err == nil {
		t.Fatal("a different scope must fail")
	}
	if err := confirmScope(1<<22, "/x"); err == nil {
		t.Fatal("a missing process must fail")
	}
}
