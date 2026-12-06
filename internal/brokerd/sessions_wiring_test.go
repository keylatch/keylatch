//go:build linux

package brokerd

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
)

// The launcher registers from pid 100; the harness (101) and its children sit
// below it. Peer 4242 is an unrelated process of the same user.
var wiringProcs = map[int]fakeProc{
	1:    {0, 1},
	100:  {1, 5},
	101:  {100, 6},
	102:  {101, 7},
	4242: {1, 9999},
}

func launcherPeer(cgroup string) control.Peer {
	return control.Peer{UID: 1000, PID: 100, Start: "5", Cgroup: cgroup}
}

func registerThroughBroker(t *testing.T, h *harness) brokerapi.Response {
	t.Helper()
	fakeProcs(h.srv.sessions, wiringProcs)
	resp := h.sendAs(t, launcherPeer(""), host, brokerapi.Request{Op: brokerapi.OpSessionRegister, Session: &brokerapi.SessionRequest{ID: agentID, Cgroup: agentScope}})
	if !resp.OK || resp.Session.PID != 100 || resp.Session.Start != 5 {
		t.Fatalf("register = %+v", resp)
	}
	return resp
}

func TestServerClassifiesAnEscapedDescendantAsAgent(t *testing.T) {
	h := newHarness(t, nil)
	registerThroughBroker(t, h)
	gone := "/user.slice/user-1000.slice/user@1000.service/init.scope"

	for pid, want := range map[int]callerkind.Kind{101: callerkind.Agent, 102: callerkind.Agent, 4242: callerkind.Host} {
		got := h.srv.callers.Peer(callerkind.Evidence{PID: pid, Cgroup: gone, SharesNamespaces: true})
		if got.Kind != want {
			t.Errorf("pid %d outside the scope = %+v, want %s", pid, got, want)
		}
	}
	got := h.srv.callers.Peer(callerkind.Evidence{PID: 102, Cgroup: gone, SharesNamespaces: true})
	if len(got.Reasons) != 1 || got.Reasons[0] != "agent-lineage" {
		t.Fatalf("reasons = %v, want agent-lineage", got.Reasons)
	}
	// The scope itself still classifies by cgroup.
	if got := h.srv.callers.Peer(callerkind.Evidence{PID: 4242, Cgroup: agentScope, SharesNamespaces: true}); got.Kind != callerkind.Agent || got.Reasons[0] != "agent-scope" {
		t.Fatalf("a process in the scope = %+v", got)
	}
}

func TestSessionEndIsForTheLauncherOnly(t *testing.T) {
	h := newHarness(t, nil)
	registerThroughBroker(t, h)
	end := brokerapi.Request{Op: brokerapi.OpSessionEnd, Session: &brokerapi.SessionRequest{ID: agentID}}

	// An agent inside the scope, another process of the user, and another user.
	for name, peer := range map[string]control.Peer{
		"the harness":    {UID: 1000, PID: 101, Start: "6", Cgroup: agentScope},
		"a bystander":    {UID: 1000, PID: 4242, Start: "9999"},
		"a recycled pid": {UID: 1000, PID: 100, Start: "77"},
		"another user":   {UID: 1001, PID: 100, Start: "5"},
	} {
		resp := h.sendAs(t, peer, host, end)
		if resp.OK || resp.Code != brokerapi.CodeRefused {
			t.Errorf("%s ended the session: %+v", name, resp)
		}
	}
	if !h.srv.sessions.InAgentScope(agentScope) {
		t.Fatal("the session ended without its launcher")
	}
	if resp := h.sendAs(t, launcherPeer(""), host, end); !resp.OK {
		t.Fatalf("the launcher could not end its session: %+v", resp)
	}
	if h.srv.sessions.InAgentScope(agentScope) {
		t.Fatal("the session survived its end")
	}
}

func TestSessionRegisterRefusesAnUnpinnedPeerAndARepeat(t *testing.T) {
	h := newHarness(t, nil)
	reg := brokerapi.Request{Op: brokerapi.OpSessionRegister, Session: &brokerapi.SessionRequest{ID: agentID, Cgroup: agentScope}}
	for name, peer := range map[string]control.Peer{
		"no start time": {UID: 1000, PID: 100},
		"start 0":       {UID: 1000, PID: 100, Start: "0"},
		"no pid":        {UID: 1000, Start: "5"},
	} {
		resp := h.sendAs(t, peer, host, reg)
		if resp.OK || resp.Code != brokerapi.CodeRefused || !strings.Contains(resp.Error, "cannot be identified") {
			t.Errorf("%s: register = %+v", name, resp)
		}
	}
	if h.srv.sessions.InAgentScope(agentScope) {
		t.Fatal("a refused registration left a session")
	}

	registerThroughBroker(t, h)
	// A second registration of the live id, even by the launcher, does not
	// repoint the scope.
	other := reg
	other.Session = &brokerapi.SessionRequest{ID: agentID, Cgroup: strings.Replace(agentScope, "app.slice", "other.slice", 1)}
	if resp := h.sendAs(t, launcherPeer(""), host, other); resp.OK || resp.Code != brokerapi.CodeRefused {
		t.Fatalf("re-register = %+v", resp)
	}
	if !h.srv.sessions.InAgentScope(agentScope) || h.srv.sessions.InAgentScope(other.Session.Cgroup) {
		t.Fatal("the live session's scope was replaced")
	}
}
