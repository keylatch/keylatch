package brokerd

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// A peer the walk proves to be the user's own is a host, never a human: the
// classification removes the agent gate and nothing else, so every human-only
// action still needs a presence proof.
func TestMacHostPeerStillNeedsPresence(t *testing.T) {
	srv := newMacSessionServer(t)
	id := strings.Repeat("c3", 8)
	if r := srv.ext.register(nil, srv.peer(200), callerkind.Result{}, id, ""); !r.OK {
		t.Fatalf("register: %+v", r)
	}
	classifier := &callerkind.Classifier{NoHuman: true, AgentScope: srv.s.InAgentScope, AgentPeer: srv.s.AgentPeer, Chain: func(int) []llmcontext.Process { return nil }}
	stamp := func(pid int) string { return srv.f.m.scope(macUser, srv.f.table.procs[pid].ref(pid), true) }

	host := classifier.Peer(callerkind.Evidence{PID: 110, Cgroup: stamp(110), SharesNamespaces: true})
	if host.Kind != callerkind.Host || !host.MayAskPresence() {
		t.Errorf("the user's shell = %+v, want a host that asks for presence", host)
	}
	if host.Kind == callerkind.Human {
		t.Error("a host must never classify as human: the presence proof is what makes one")
	}
	agent := classifier.Peer(callerkind.Evidence{PID: 300, Cgroup: stamp(300), SharesNamespaces: true})
	if agent.Kind != callerkind.Agent || agent.MayAskPresence() {
		t.Errorf("the harness = %+v, want an agent that cannot ask for presence", agent)
	}
	// A process that an agent got a long-lived process of the user's to start
	// is below that ancestor, so it is classified as the user's. It gets only
	// the host's rights.
	srv.f.table.add(130, 100, 1)
	if got := classifier.Peer(callerkind.Evidence{PID: 130, Cgroup: stamp(130), SharesNamespaces: true}); got.Kind != callerkind.Host {
		t.Errorf("a child of the terminal = %+v, want host", got)
	}
}

func TestMacAncestorsRefusesAnUnreadableOrLoopingChain(t *testing.T) {
	f := newMacFixture(t)
	launcher := f.table.procs[200].ref(200)
	f.table.broken[100] = true
	if _, err := f.m.ancestors(launcher); err == nil || !strings.Contains(err.Error(), "down to launchd") {
		t.Errorf("unreadable ancestor: %v", err)
	}
	f.table.broken = map[int]bool{}
	f.table.add(100, 110, 1) // terminal below the shell: a loop
	if _, err := f.m.ancestors(launcher); err == nil {
		t.Error("a looping chain was accepted")
	}
}
