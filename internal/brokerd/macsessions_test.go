package brokerd

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
)

// fakeTable is a process table the test edits between classifications.
type fakeTable struct {
	procs map[int]procInfo
	// broken makes Info fail for these pids with a read error.
	broken map[int]bool
}

func (f *fakeTable) Info(pid int) (procInfo, error) {
	if f.broken[pid] {
		return procInfo{}, fmt.Errorf("read process %d: permission denied", pid)
	}
	i, ok := f.procs[pid]
	if !ok {
		return procInfo{}, fmt.Errorf("process %d is gone: %w", pid, fs.ErrNotExist)
	}
	return i, nil
}

func (f *fakeTable) add(pid, ppid int, version uint32) procRef {
	i := procInfo{PPID: ppid, Start: uint64(1_000_000 + pid), Version: version}
	f.procs[pid] = i
	return i.ref(pid)
}

const macUser = 501

// macFixture is a user with a terminal (pid 100), a shell (110) and a launcher
// (200) running a harness (300) with a child (310).
type macFixture struct {
	t       *testing.T
	table   *fakeTable
	m       *macScopes
	live    map[string]bool
	scope   string
	session *macSession
}

func newMacFixture(t *testing.T) *macFixture {
	t.Helper()
	f := &macFixture{t: t, table: &fakeTable{procs: map[int]procInfo{}, broken: map[int]bool{}}, live: map[string]bool{"s1": true}}
	f.table.add(1, 0, 1)
	f.table.add(100, 1, 1)
	f.table.add(110, 100, 1)
	launcher := f.table.add(200, 110, 1)
	f.table.add(300, 200, 1)
	f.table.add(310, 300, 1)
	f.m = newMacScopes(f.table, func(id string) bool { return f.live[id] }, nil)
	f.scope = macScope(macUser, "s1")
	hosts, err := f.m.ancestors(launcher)
	if err != nil {
		t.Fatal(err)
	}
	f.session = &macSession{uid: macUser, cgroup: f.scope, launcher: launcher, hosts: hosts, known: map[procRef]struct{}{}}
	f.m.sessions["s1"] = f.session
	return f
}

func (f *macFixture) classify(pid int) string {
	f.t.Helper()
	i, err := f.table.Info(pid)
	if err != nil {
		return f.m.scope(macUser, procRef{pid: pid}, false)
	}
	return f.m.scope(macUser, i.ref(pid), true)
}

func TestMacAncestors(t *testing.T) {
	f := newMacFixture(t)
	want := []int{100, 110}
	if len(f.session.hosts) != len(want) {
		t.Fatalf("hosts = %v, want the terminal and the shell", f.session.hosts)
	}
	for _, pid := range want {
		if _, ok := f.session.hosts[f.table.procs[pid].ref(pid)]; !ok {
			t.Errorf("pid %d is not recorded as a host", pid)
		}
	}
}

func TestMacHarnessAndChildrenAreAgents(t *testing.T) {
	f := newMacFixture(t)
	for _, pid := range []int{300, 310} {
		if got := f.classify(pid); got != f.scope {
			t.Errorf("pid %d: scope %q, want %q", pid, got, f.scope)
		}
	}
}

func TestMacHostProcessesAreNotAgents(t *testing.T) {
	f := newMacFixture(t)
	f.table.add(120, 110, 1) // another command in the user's shell
	f.table.add(121, 120, 1)
	for _, pid := range []int{110, 120, 121, 200} {
		if got := f.classify(pid); got != "" {
			t.Errorf("pid %d: scope %q, want the user's own", pid, got)
		}
	}
}

func TestMacLostLineageIsAnAgent(t *testing.T) {
	f := newMacFixture(t)
	// A double-forked grandchild: its parent exited and launchd adopted it.
	f.table.add(400, 1, 1)
	if got := f.classify(400); got != f.scope {
		t.Errorf("reparented process: scope %q, want %q", got, f.scope)
	}
	// An unrelated launchd child is just as unproven.
	f.table.add(401, 0, 1)
	if got := f.classify(401); got != f.scope {
		t.Errorf("parentless process: scope %q, want %q", got, f.scope)
	}
}

func TestMacRecycledPidIsNotTheLauncher(t *testing.T) {
	f := newMacFixture(t)
	// The launcher's pid was reused by a process with another PID version. A
	// process below it is not matched as a descendant of the launcher.
	f.table.add(200, 110, 2)
	f.table.add(350, 200, 1)
	if got := f.classify(350); got != "" {
		t.Errorf("below a recycled launcher pid inside the user's shell: scope %q, want the user's own", got)
	}
	// With the recycled process outside the user's shell, the lineage proves
	// nothing and the process is an agent, not a match.
	f.table.add(200, 1, 2)
	if got := f.classify(350); got != f.scope {
		t.Errorf("below a recycled launcher pid reparented to launchd: scope %q, want %q", got, f.scope)
	}
	// A peer that claims the launcher's pid with another version is not the launcher.
	i := f.table.procs[200]
	if f.session.launcher == i.ref(200) {
		t.Fatal("the recycled process must not equal the pinned launcher")
	}
}

func TestMacPeerVersionMismatchIsAnAgent(t *testing.T) {
	f := newMacFixture(t)
	i := f.table.procs[110]
	// The audit token says version 7, the table says 1: the peer is not the
	// process in the table, so nothing about it is proven.
	if got := f.m.scope(macUser, procRef{110, i.Start, 7}, true); got != f.scope {
		t.Errorf("version mismatch: scope %q, want %q", got, f.scope)
	}
	if got := f.m.scope(macUser, procRef{110, i.Start + 1, 1}, true); got != f.scope {
		t.Errorf("start mismatch: scope %q, want %q", got, f.scope)
	}
}

func TestMacUnreadableWalkIsAnAgent(t *testing.T) {
	f := newMacFixture(t)
	f.table.add(120, 110, 1)
	f.table.broken[110] = true
	if got := f.classify(120); got != f.scope {
		t.Errorf("parent unreadable: scope %q, want %q", got, f.scope)
	}
	f.table.broken = map[int]bool{}
	delete(f.table.procs, 110) // parent exited between the reads
	if got := f.classify(120); got != f.scope {
		t.Errorf("parent gone: scope %q, want %q", got, f.scope)
	}
}

func TestMacLoopIsAnAgent(t *testing.T) {
	f := newMacFixture(t)
	f.table.add(500, 501, 1)
	f.table.add(501, 500, 1)
	if got := f.classify(500); got != f.scope {
		t.Errorf("loop: scope %q, want %q", got, f.scope)
	}
}

func TestMacNoSessionMeansNoAgent(t *testing.T) {
	f := newMacFixture(t)
	f.table.add(400, 1, 1)
	if got := f.m.scope(macUser+1, procRef{400, f.table.procs[400].Start, 1}, true); got != "" {
		t.Errorf("another user: scope %q, want none", got)
	}
	f.live["s1"] = false
	if got := f.classify(400); got != "" {
		t.Errorf("ended session: scope %q, want none", got)
	}
}

func TestMacKnownAgentStaysAgent(t *testing.T) {
	f := newMacFixture(t)
	if got := f.classify(310); got != f.scope {
		t.Fatalf("scope %q, want %q", got, f.scope)
	}
	// The launcher and the harness exit and the child is adopted by launchd.
	delete(f.table.procs, 200)
	delete(f.table.procs, 300)
	i := f.table.procs[310]
	i.PPID = 1
	f.table.procs[310] = i
	if got := f.classify(310); got != f.scope {
		t.Errorf("orphaned agent: scope %q, want %q", got, f.scope)
	}
}

func TestMacUnidentifiedPeerIsAnAgent(t *testing.T) {
	f := newMacFixture(t)
	if got := f.m.scope(macUser, procRef{pid: 110}, false); got != f.scope {
		t.Errorf("unproven peer: scope %q, want %q", got, f.scope)
	}
}

func TestParseMacStart(t *testing.T) {
	for in, want := range map[string]uint64{"1700000000.000123": 1_700_000_000_000_123, "5.999999": 5_999_999} {
		if got, err := parseMacStart(in); err != nil || got != want {
			t.Errorf("parseMacStart(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "12", "a.1", "1.b", "1.1000000", "-1.0"} {
		if _, err := parseMacStart(in); err == nil {
			t.Errorf("parseMacStart(%q) accepted", in)
		}
	}
}

func TestAuditTokenPidVersion(t *testing.T) {
	tok := auditToken{0, 501, 20, 501, 20, 321, 100008, 9}
	if tok.pid() != 321 || tok.pidVersion() != 9 {
		t.Fatalf("pid %d version %d", tok.pid(), tok.pidVersion())
	}
}

// macSessionServer is a Sessions table and macScopes over a fake process table,
// with the audit token the test chooses.
type macSessionServer struct {
	f   *macFixture
	s   *Sessions
	ext *macSessionExt
	tok auditToken
}

func newMacSessionServer(t *testing.T) *macSessionServer {
	t.Helper()
	srv := &macSessionServer{}
	f := newMacFixture(t)
	f.m.sessions = map[string]*macSession{}
	s := NewSessions([]byte("key"), func() time.Time { return time.Unix(1_800_000_000, 0) })
	s.stat = func(pid int) (int, uint64, error) {
		i, err := f.table.Info(pid)
		return i.PPID, i.Start, err
	}
	f.m.live = registeredIn(s)
	f.m.peerToken = func(control.Conn) (auditToken, error) { return srv.tok, nil }
	srv.f, srv.s, srv.ext = f, s, &macSessionExt{m: f.m, s: s}
	return srv
}

func (srv *macSessionServer) peer(pid int) control.Peer {
	i := srv.f.table.procs[pid]
	srv.tok = auditToken{0, macUser, 20, macUser, 20, uint32(pid), 100008, i.Version}
	return control.Peer{UID: macUser, PID: pid, Start: fmt.Sprintf("%d.%06d", i.Start/1_000_000, i.Start%1_000_000)}
}

func registeredIn(s *Sessions) func(string) bool {
	return func(id string) bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		sc, ok := s.scopes[id]
		return ok && s.live(sc)
	}
}

func TestMacRegisterPinsTheLauncherAndItsHosts(t *testing.T) {
	srv := newMacSessionServer(t)
	id := strings.Repeat("a1", 8)
	resp := srv.ext.register(nil, srv.peer(200), callerkind.Result{}, id, "")
	if !resp.OK || resp.Session == nil || resp.Session.Ticket == "" || resp.Session.PID != 200 {
		t.Fatalf("register: %+v", resp)
	}
	scope := macScope(macUser, id)
	if got := srv.f.m.scope(macUser, srv.f.table.procs[300].ref(300), true); got != scope {
		t.Errorf("harness: scope %q, want %q", got, scope)
	}
	if got := srv.f.m.scope(macUser, srv.f.table.procs[110].ref(110), true); got != "" {
		t.Errorf("the user's shell: scope %q, want none", got)
	}
	if _, ok := srv.s.Lookup(resp.Session.Ticket, macUser); !ok {
		t.Error("the ticket is not valid for the session")
	}
	// An agent cannot end the session, the launcher can.
	if r := srv.ext.end(srv.peer(300), id); r.OK {
		t.Error("the harness ended its own session")
	}
	if r := srv.ext.end(srv.peer(200), id); !r.OK {
		t.Errorf("the launcher could not end the session: %+v", r)
	}
	if got := srv.f.m.scope(macUser, srv.f.table.procs[300].ref(300), true); got != "" {
		t.Errorf("after the session ended: scope %q, want none", got)
	}
}

func TestMacRegisterRefusesALauncherUnderLaunchd(t *testing.T) {
	srv := newMacSessionServer(t)
	// A launcher whose parent is launchd has no host side to record.
	srv.f.table.add(400, 1, 1)
	id := strings.Repeat("c3", 8)
	r := srv.ext.register(nil, srv.peer(400), callerkind.Result{}, id, "")
	if r.OK || r.Code != brokerapi.CodeUnavailable || r.Error != "keylatch run --agent must run from a terminal session" {
		t.Fatalf("a launcher under launchd registered: %+v", r)
	}
	if srv.f.m.live(id) {
		t.Error("the refused session is live")
	}
}

func TestMacRegisterRefusals(t *testing.T) {
	srv := newMacSessionServer(t)
	id := strings.Repeat("b2", 8)
	if r := srv.ext.register(nil, srv.peer(200), callerkind.Result{Kind: callerkind.Agent}, id, ""); r.OK || r.Code != brokerapi.CodeRefused {
		t.Errorf("an agent registered a session: %+v", r)
	}
	if r := srv.ext.register(nil, srv.peer(200), callerkind.Result{}, id, "/user-501.slice/x"); r.OK || r.Code != brokerapi.CodeBadRequest {
		t.Errorf("a control group was accepted: %+v", r)
	}
	// The token names another version than the process table: not the launcher.
	p := srv.peer(200)
	srv.tok[7]++
	if r := srv.ext.register(nil, p, callerkind.Result{}, id, ""); r.OK {
		t.Errorf("a token with the wrong PID version registered: %+v", r)
	}
	// The token names another process than the socket peer.
	p = srv.peer(200)
	srv.tok[5] = 999
	if r := srv.ext.register(nil, p, callerkind.Result{}, id, ""); r.OK {
		t.Errorf("a token for another pid registered: %+v", r)
	}
	// A chain that cannot be read down to launchd is refused, not recorded
	// in part.
	p = srv.peer(200)
	srv.f.table.broken[100] = true
	if r := srv.ext.register(nil, p, callerkind.Result{}, id, ""); r.OK || r.Code != brokerapi.CodeUnavailable || !strings.Contains(r.Error, "down to launchd") {
		t.Errorf("registered with an unreadable ancestor: %+v", r)
	}
	srv.f.table.broken = map[int]bool{}
	// An unreadable process table cannot pin anything.
	p = srv.peer(200)
	srv.f.table.broken[200] = true
	if r := srv.ext.register(nil, p, callerkind.Result{}, id, ""); r.OK || r.Code != brokerapi.CodeUnavailable {
		t.Errorf("registered with an unreadable table: %+v", r)
	}
}
