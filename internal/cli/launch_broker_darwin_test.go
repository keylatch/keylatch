//go:build darwin

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

func TestLaunchThroughBroker(t *testing.T) {
	f := &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpSessionRegister {
			return brokerapi.Response{OK: true, Session: &brokerapi.SessionInfo{ID: r.Session.ID, Ticket: "ticket-from-the-daemon"}}
		}
		return brokerapi.Response{}
	}}
	useFakeBroker(t, f)

	c := &cobra.Command{}
	var out bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetIn(strings.NewReader(""))
	c.SetContext(context.Background())
	err := launchThroughBroker(c, llmcontext.DefaultLookup, []string{"sh", "-c", "echo ticket=$" + llmcontext.TicketEnv})
	if err != nil || !strings.Contains(out.String(), "ticket=ticket-from-the-daemon") {
		t.Fatalf("launch: %v (%q)", err, out.String())
	}
	if got := f.ops(); len(got) != 2 || got[0] != brokerapi.OpSessionRegister || got[1] != brokerapi.OpSessionEnd {
		t.Fatalf("ops = %v, want register then end", got)
	}
	if s := f.calls[0].Session; s == nil || s.Cgroup != "" {
		t.Fatalf("a macOS session names no control group: %+v", s)
	}
}

func TestLaunchThroughBrokerRefusedRegistration(t *testing.T) {
	f := &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{Code: brokerapi.CodeRefused, Error: "refused"}
	}}
	useFakeBroker(t, f)
	c := &cobra.Command{}
	c.SetContext(context.Background())
	c.SetIn(strings.NewReader(""))
	if err := launchThroughBroker(c, llmcontext.DefaultLookup, []string{"true"}); err == nil {
		t.Fatal("launch ran the harness although the broker refused the session")
	}
	if got := f.ops(); len(got) != 1 {
		t.Fatalf("ops = %v, want only the registration", got)
	}
}
