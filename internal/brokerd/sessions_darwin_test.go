//go:build darwin

package brokerd

import (
	"strings"
	"testing"
	"time"
)

// On macOS a session classifies by the scope stamped on the peer, so a peer
// stamped as the user's own is not an agent through AgentPeer either, even
// while its user has a live session with a pinned launcher.
func TestAgentPeerIsFalseOnDarwin(t *testing.T) {
	s := NewSessions([]byte("key"), func() time.Time { return time.Unix(1_800_000_000, 0) })
	s.stat = func(int) (int, uint64, error) { return 1, 7, nil }
	id := strings.Repeat("d4", 8)
	scope := macScope(501, id)
	if _, err := s.register(501, id, scope, Launcher{PID: 200, Start: 7}); err != nil {
		t.Fatal(err)
	}
	if s.AgentPeer(300, "") {
		t.Error("a peer stamped as the user's own is an agent through AgentPeer")
	}
	if s.AgentPeer(300, "/user-501.slice/other") {
		t.Error("AgentPeer must not classify by lineage on macOS")
	}
	if !s.InAgentScope(scope) {
		t.Error("the stamped scope no longer classifies as an agent")
	}
}
