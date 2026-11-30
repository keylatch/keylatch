//go:build unix

package brokerd

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/control"
)

type fakeProc struct {
	ppid  int
	start uint64
}

// fakeProcs is a /proc replacement: pid -> parent and start time.
func fakeProcs(s *Sessions, procs map[int]fakeProc) {
	s.blind = false
	s.stat = func(pid int) (int, uint64, error) {
		p, ok := procs[pid]
		if !ok {
			return 0, 0, fs.ErrNotExist
		}
		return p.ppid, p.start, nil
	}
}

const (
	otherScope  = "/user.slice/user-1000.slice/user@1000.service/app.slice/run-r1234.scope"
	launcherPID = 100
)

func registerBound(t *testing.T, s *Sessions) {
	t.Helper()
	if _, err := s.Register(1000, agentID, agentScope); err != nil {
		t.Fatal(err)
	}
	s.Bind(1000, agentID, Launcher{PID: launcherPID, Start: 5})
}

func TestAgentPeerFollowsPinnedAncestryOutOfTheScope(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	fakeProcs(s, map[int]fakeProc{
		1:   {0, 1},
		100: {1, 5},   // keylatch run --agent
		101: {100, 6}, // harness, in the scope
		102: {101, 7}, // moved itself into another delegated cgroup
		103: {102, 8}, // its child
		300: {1, 9},   // unrelated process of the same user
		301: {300, 9}, // its child
		302: {1, 9},
		// 400 claims launcher pid 100 as parent but the launcher was recycled.
	})
	for pid, want := range map[int]bool{101: true, 102: true, 103: true, 300: false, 301: false, 100: false} {
		if got := s.AgentPeer(pid, otherScope); got != want {
			t.Errorf("pid %d outside the scope: agent = %v, want %v", pid, got, want)
		}
	}
	if !s.AgentPeer(300, agentScope+"/child") {
		t.Error("a process in a child cgroup of the scope must be an agent")
	}
	if s.AgentPeer(302, agentScope+"x") {
		t.Error("a look-alike cgroup path matched")
	}
}

func TestAgentPeerChecksTheLauncherStartTime(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	// pid 100 now belongs to a different process (start 77): its children are not the harness.
	fakeProcs(s, map[int]fakeProc{1: {0, 1}, 100: {1, 77}, 101: {100, 78}})
	if s.AgentPeer(101, otherScope) {
		t.Fatal("a child of a recycled launcher pid classified as agent")
	}
}

func TestAgentPeerWithoutBoundLauncherUsesScopeOnly(t *testing.T) {
	s, _ := newSessions()
	if _, err := s.Register(1000, agentID, agentScope); err != nil {
		t.Fatal(err)
	}
	fakeProcs(s, map[int]fakeProc{1: {0, 1}, 0: {0, 0}, 101: {0, 6}})
	if s.AgentPeer(101, otherScope) {
		t.Fatal("an unbound session must not match by ancestry")
	}
}

func TestAgentPeerRemembersLostLineage(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	procs := map[int]fakeProc{1: {0, 1}, 100: {1, 5}, 200: {100, 10}, 201: {1, 11}}
	fakeProcs(s, procs)
	// A process seen in the scope is remembered ...
	if !s.AgentPeer(200, agentScope) {
		t.Fatal("a process in the scope")
	}
	// ... and when it double-forks away: moved cgroup, reparented to init.
	procs[200] = fakeProc{1, 10}
	if !s.AgentPeer(200, otherScope) {
		t.Fatal("a known agent that lost its lineage must stay an agent")
	}
	// A child of that known process is below it, even though the launcher is out of its chain.
	procs[210] = fakeProc{200, 12}
	if !s.AgentPeer(210, otherScope) {
		t.Fatal("a descendant of a known agent")
	}
	// A reused pid (new start time) is not the remembered process.
	procs[200] = fakeProc{1, 99}
	if s.AgentPeer(200, otherScope) {
		t.Fatal("a recycled pid inherited the agent verdict")
	}
	// An orphan never seen anywhere is undetermined here; the caller's fail-closed rules decide.
	if s.AgentPeer(201, otherScope) {
		t.Fatal("an unknown orphan matched")
	}
}

func TestAgentPeerUnreadableProcIsNotAMatch(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	fakeProcs(s, map[int]fakeProc{})
	if !s.AgentPeer(101, otherScope) {
		t.Fatal("an unreadable process of a user with a launched session must count as an agent")
	}
	if s.AgentPeer(101, "/user.slice/user-1001.slice/session-3.scope") {
		t.Fatal("an unreadable process of another user was classified")
	}
	if s.AgentPeer(101, "/system.slice/cron.service") {
		t.Fatal("an unreadable system process was classified")
	}
	if !s.AgentPeer(101, agentScope) {
		t.Fatal("the scope still matches when /proc is unreadable")
	}
}

func TestAgentPeerKeepsASessionWhileItsLauncherRuns(t *testing.T) {
	s, now := newSessions()
	registerBound(t, s)
	procs := map[int]fakeProc{1: {0, 1}, 100: {1, 5}, 101: {100, 6}}
	fakeProcs(s, procs)
	*now = now.Add(SessionTTL + 1)
	if !s.AgentPeer(101, otherScope) || !s.InAgentScope(agentScope) {
		t.Fatal("a session lapsed under its running launcher")
	}
	if _, err := s.Register(1000, agentID, agentScope); !errors.Is(err, ErrSessionExists) {
		t.Fatalf("re-registering a live launcher's session = %v", err)
	}
	delete(procs, 100)
	if s.AgentPeer(101, otherScope) || s.InAgentScope(agentScope) {
		t.Fatal("a session outlived its launcher and its TTL")
	}
	if _, err := s.Register(1000, agentID, agentScope); err != nil {
		t.Fatalf("register after the launcher is gone: %v", err)
	}
}

func TestAgentPeerSurvivesDeepNesting(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	procs := map[int]fakeProc{1: {0, 1}, 100: {1, 5}}
	parent := 100
	for pid := 1000; pid < 1300; pid++ {
		procs[pid] = fakeProc{parent, uint64(pid)}
		parent = pid
	}
	fakeProcs(s, procs)
	if !s.AgentPeer(parent, otherScope) {
		t.Fatal("a process 300 levels below the launcher was not an agent")
	}
	// The same depth below an unrelated root is proven clean.
	procs[1000] = fakeProc{1, 1000}
	s, _ = newSessions()
	registerBound(t, s)
	fakeProcs(s, procs)
	if s.AgentPeer(parent, otherScope) {
		t.Fatal("a deep chain that reaches init without the launcher matched")
	}
}

func TestAgentPeerLoopIsUnproven(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	fakeProcs(s, map[int]fakeProc{1: {0, 1}, 100: {1, 5}, 200: {201, 8}, 201: {200, 9}})
	if !s.AgentPeer(200, otherScope) {
		t.Fatal("a parent loop must count as an agent")
	}
	if s.AgentPeer(200, "/user.slice/user-1001.slice/x.scope") {
		t.Fatal("a parent loop of another user's process matched")
	}
}

// racyProcs answers from a script, so a parent can exit between two reads.
func racyProcs(s *Sessions, stat func(pid int) (int, uint64, error)) {
	s.blind = false
	s.stat = stat
}

func TestAgentPeerRetriesWhenTheParentExitsMidWalk(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	died := false
	racyProcs(s, func(pid int) (int, uint64, error) {
		switch pid {
		case 100:
			return 1, 5, nil
		case 101:
			died = true
			return 0, 0, fs.ErrNotExist
		case 102:
			if died {
				return 100, 7, nil // reparented to the launcher, which is the subreaper
			}
			return 101, 7, nil
		}
		return 0, 0, fs.ErrNotExist
	})
	if !s.AgentPeer(102, otherScope) {
		t.Fatal("a child whose parent exited during the walk must still be traced to the launcher")
	}
}

func TestAgentPeerParentThatKeepsChangingIsUnproven(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	n := 0
	racyProcs(s, func(pid int) (int, uint64, error) {
		switch pid {
		case 300:
			n++
			return 400 + n%2, 9, nil
		case 400, 401:
			return 1, 3, nil
		}
		return 0, 0, fs.ErrNotExist
	})
	if !s.AgentPeer(300, otherScope) {
		t.Fatal("an unstable lineage must count as an agent")
	}
}

func TestAgentPeerParentThatVanishesIsUnproven(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	racyProcs(s, func(pid int) (int, uint64, error) {
		if pid == 300 {
			return 400, 9, nil
		}
		return 0, 0, fs.ErrNotExist
	})
	if !s.AgentPeer(300, otherScope) {
		t.Fatal("a parent that cannot be read must count as an agent")
	}
	// A peer whose own stat fails is unproven too.
	racyProcs(s, func(int) (int, uint64, error) { return 0, 0, fs.ErrNotExist })
	if !s.AgentPeer(301, otherScope) {
		t.Fatal("a peer that cannot be read must count as an agent")
	}
}

func TestAgentPeerHiddenProcIsUnproven(t *testing.T) {
	s, _ := newSessions()
	fakeProcs(s, map[int]fakeProc{1: {0, 1}, 300: {1, 9}})
	s.blind = true
	if s.AgentPeer(300, otherScope) {
		t.Fatal("no session is registered, nothing to prove")
	}
	registerBound(t, s)
	if !s.AgentPeer(300, otherScope) {
		t.Fatal("with /proc hidden, a user's process must count as an agent")
	}
	if s.AgentPeer(300, "/user.slice/user-1001.slice/x.scope") {
		t.Fatal("another user's process matched")
	}
	// A session whose launcher cannot be checked stays live.
	s.stat = func(int) (int, uint64, error) { return 0, 0, fs.ErrNotExist }
	s.now = func() time.Time { return time.Unix(1_800_000_000, 0).Add(2 * SessionTTL) }
	if !s.InAgentScope(agentScope) {
		t.Fatal("a session lapsed while /proc is hidden")
	}
}

func TestUIDOfCgroup(t *testing.T) {
	for cg, want := range map[string]uint32{otherScope: 1000, "/user.slice/user-0.slice/x": 0} {
		if got, ok := uidOfCgroup(cg); !ok || got != want {
			t.Errorf("uidOfCgroup(%q) = %d, %v", cg, got, ok)
		}
	}
	for _, cg := range []string{"", "/", "/system.slice/x.service", "/user.slice/user-x.slice/a", "/user.slice/user-5"} {
		if _, ok := uidOfCgroup(cg); ok {
			t.Errorf("uidOfCgroup(%q) matched", cg)
		}
	}
}

func TestRegisterForRefusesAPeerWithoutIdentity(t *testing.T) {
	for name, p := range map[string]control.Peer{
		"pid 0":           {UID: 1000, PID: 0, Start: "5"},
		"empty start":     {UID: 1000, PID: 100},
		"start 0":         {UID: 1000, PID: 100, Start: "0"},
		"unparsable":      {UID: 1000, PID: 100, Start: "x"},
		"negative number": {UID: 1000, PID: -1, Start: "5"},
	} {
		s, _ := newSessions()
		if _, _, err := s.RegisterFor(p, agentID, agentScope); !errors.Is(err, ErrNoLauncher) {
			t.Errorf("%s: RegisterFor = %v, want ErrNoLauncher", name, err)
		}
		if s.InAgentScope(agentScope) {
			t.Errorf("%s: a refused registration left a session", name)
		}
	}
	s, _ := newSessions()
	ticket, l, err := s.RegisterFor(control.Peer{UID: 1000, PID: 100, Start: "5"}, agentID, agentScope)
	if err != nil || ticket == "" || l != (Launcher{PID: 100, Start: 5}) {
		t.Fatalf("RegisterFor = %q, %+v, %v", ticket, l, err)
	}
	if !s.EndBy(control.Peer{UID: 1000, PID: 100, Start: "5"}, agentID) {
		t.Fatal("the launcher registered by RegisterFor cannot end its session")
	}
}

func TestEndByRequiresTheBoundLauncher(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	launcher := control.Peer{UID: 1000, PID: launcherPID, Start: "5"}
	for name, p := range map[string]control.Peer{
		"an agent in the scope":    {UID: 1000, PID: 101, Start: "6"},
		"a recycled launcher pid":  {UID: 1000, PID: launcherPID, Start: "6"},
		"the launcher's uid wrong": {UID: 1001, PID: launcherPID, Start: "5"},
		"no start time":            {UID: 1000, PID: launcherPID},
	} {
		if s.EndBy(p, agentID) {
			t.Errorf("%s ended the session", name)
		}
	}
	if !s.InAgentScope(agentScope) {
		t.Fatal("the session ended without the launcher")
	}
	if !s.EndBy(launcher, agentID) {
		t.Fatal("the launcher could not end its session")
	}
	if s.InAgentScope(agentScope) || s.EndBy(launcher, agentID) {
		t.Fatal("the session survived its end")
	}
}

func TestEndByRefusesAnUnboundSession(t *testing.T) {
	s, _ := newSessions()
	if _, err := s.Register(1000, agentID, agentScope); err != nil {
		t.Fatal(err)
	}
	if s.EndBy(control.Peer{UID: 1000, PID: 0, Start: "0"}, agentID) {
		t.Fatal("a session with no pinned launcher was ended")
	}
}

func TestRegisterRefusesALiveIDAndBindIsOnce(t *testing.T) {
	s, now := newSessions()
	registerBound(t, s)
	fakeProcs(s, map[int]fakeProc{1: {0, 1}})
	other := "/user.slice/user-1000.slice/user@1000.service/app.slice/keylatch-agent-" + agentID + ".scope"
	if _, err := s.Register(1000, agentID, other); !errors.Is(err, ErrSessionExists) {
		t.Fatalf("re-register = %v", err)
	}
	s.Bind(1000, agentID, Launcher{PID: 999, Start: 1})
	if !s.EndBy(control.Peer{UID: 1000, PID: launcherPID, Start: "5"}, agentID) {
		t.Fatal("a second Bind replaced the pinned launcher")
	}
	// An expired id can be registered again.
	registerBound(t, s)
	*now = now.Add(SessionTTL + 1)
	if _, err := s.Register(1000, agentID, agentScope); err != nil {
		t.Fatalf("register after expiry: %v", err)
	}
}

func TestKnownSetIsBounded(t *testing.T) {
	s, _ := newSessions()
	registerBound(t, s)
	procs := map[int]fakeProc{1: {0, 1}}
	fakeProcs(s, procs)
	for i := 0; i < maxKnownPerSession+10; i++ {
		procs[1000+i] = fakeProc{1, uint64(100 + i)}
		s.AgentPeer(1000+i, agentScope)
	}
	if n := len(s.scopes[agentID].known); n != maxKnownPerSession {
		t.Fatalf("known = %d, want %d", n, maxKnownPerSession)
	}
}

func TestParseProcStat(t *testing.T) {
	line := "4242 (we ird) (name) S 100 4242 4242 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 987654 1 2 3"
	ppid, start, err := parseProcStat(line)
	if err != nil || ppid != 100 || start != 987654 {
		t.Fatalf("parseProcStat = %d, %d, %v", ppid, start, err)
	}
	for _, bad := range []string{"", "1 (x", "1 (x) S 1 2", fmt.Sprintf("1 (x) S %s", strings.Repeat("a ", 30))} {
		if _, _, err := parseProcStat(bad); err == nil {
			t.Errorf("parseProcStat(%q) accepted", bad)
		}
	}
}
