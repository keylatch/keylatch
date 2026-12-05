package brokerd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/exitcode"
)

// macMaxDepth bounds the parent walk. A real chain is a few dozen deep.
const macMaxDepth = 4096

// ErrNoProcessTable means the daemon cannot read the process table, so no
// lineage can be proven.
var ErrNoProcessTable = errors.New("brokerd: the process table cannot be read")

// procRef names one process for as long as it lives. The PID version, which the
// kernel bumps when a pid is reused, tells a process from a later one that got
// the same pid even when both started in the same microsecond.
type procRef struct {
	pid     int
	start   uint64
	version uint32
}

// procInfo is what the daemon reads about one process: its parent, start time in
// microseconds since the epoch, and PID version.
type procInfo struct {
	PPID    int
	Start   uint64
	Version uint32
}

func (i procInfo) ref(pid int) procRef { return procRef{pid, i.Start, i.Version} }

// procTable reads processes. Info returns an error wrapping fs.ErrNotExist for
// a process that is gone.
type procTable interface {
	Info(pid int) (procInfo, error)
}

func (t auditToken) pidVersion() uint32 { return t[7] }

// parseMacStart reads the "seconds.microseconds" start time of a peer into
// microseconds since the epoch.
func parseMacStart(s string) (uint64, error) {
	sec, usec, ok := strings.Cut(s, ".")
	if !ok {
		return 0, fmt.Errorf("brokerd: bad process start time %q", s)
	}
	a, err := strconv.ParseUint(sec, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("brokerd: bad process start time %q", s)
	}
	b, err := strconv.ParseUint(usec, 10, 32)
	if err != nil || b >= 1_000_000 {
		return 0, fmt.Errorf("brokerd: bad process start time %q", s)
	}
	return a*1_000_000 + b, nil
}

// macScope is the session's name in the table. The table validates a scope as a
// per-user path ending in the session id.
func macScope(uid uint32, id string) string {
	return "/user-" + uidString(uid) + ".slice/" + scopePrefix + id + scopeSuffix
}

// macSession is one registered macOS agent session.
type macSession struct {
	uid    uint32
	cgroup string
	// launcher is the process that registered the session; the harness and
	// everything it starts descend from it.
	launcher procRef
	// hosts are the launcher's own ancestors, the user's terminal and shell. A
	// process whose walk reaches one of them before the launcher is the user's.
	hosts map[procRef]struct{}
	// known are processes proven to descend from the launcher. One that later
	// loses its parent stays an agent.
	known map[procRef]struct{}
}

// macScopes classifies peers by public ancestry. A peer is an agent when it
// descends from a live session's launcher, with pid, start time and PID version
// checked at every step. It is the user's only when its walk reaches a process
// that was an ancestor of the launcher when the session was registered. Any
// other outcome, such as a process reparented to launchd, a PID version that
// does not match, or a read that failed, leaves the lineage unproven, and an
// unproven process of a user with a live session is an agent.
//
// What this does not stop: a process the harness gets a long-lived process of
// the user's own to start (osascript "do script" to Terminal, open -a Terminal,
// tmux new-window or send-keys, keystrokes into a tty) is a child of that
// ancestor, so its walk reaches the user's side first and it is classified as
// the user's. That removes only the agent gate. The classification never grants
// a human-only action: those still need a presence proof from the person at the
// machine, and the broker's classifier never returns a human.
type macScopes struct {
	table     procTable
	live      func(id string) bool
	peerToken func(control.Conn) (auditToken, error)
	// lineage, when set, asks the Endpoint Security extension whether a peer
	// descends from a launcher. It only adds to what the walk proves.
	lineage *lineageSource

	mu       sync.Mutex
	sessions map[string]*macSession
}

func newMacScopes(table procTable, live func(string) bool, peerToken func(control.Conn) (auditToken, error)) *macScopes {
	return &macScopes{table: table, live: live, peerToken: peerToken, sessions: map[string]*macSession{}}
}

// scope returns the scope of the live session of uid the peer belongs to, or ""
// when the peer is proven to be the user's own. A peer that is not proven, or
// whose lineage cannot be proven, counts as in the first session by id, so the
// audit trail is stable.
func (m *macScopes) scope(uid uint32, peer procRef, proven bool) string {
	// The table is read outside the lock: a slow or hung read must not hold up
	// registration or other classifications. The sessions are snapshotted and
	// their fixed fields (cgroup, launcher, hosts) are read without it.
	m.mu.Lock()
	ids := make([]string, 0, len(m.sessions))
	for id, sc := range m.sessions {
		if sc.uid == uid {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	cands := make([]*macSession, 0, len(ids))
	for _, id := range ids {
		cands = append(cands, m.sessions[id])
	}
	m.mu.Unlock()
	var mine []*macSession
	for i, id := range ids {
		if m.live(id) {
			mine = append(mine, cands[i])
		}
	}
	if len(mine) == 0 {
		return ""
	}
	unproven := mine[0].cgroup
	if !proven {
		return unproven
	}
	if cur, ok := m.pin(peer.pid); !ok || cur != peer {
		return unproven
	}
	m.mu.Lock()
	for _, sc := range mine {
		if _, ok := sc.known[peer]; ok {
			m.mu.Unlock()
			return sc.cgroup
		}
	}
	m.mu.Unlock()
	cur, seen := peer, map[procRef]bool{peer: true}
	for range macMaxDepth {
		parent, top, ok := m.parent(cur)
		if !ok || top || seen[parent] {
			return m.viaLineage(peer, mine, unproven)
		}
		for _, sc := range mine {
			if parent == sc.launcher {
				m.mu.Lock()
				if len(sc.known) < maxKnownPerSession {
					sc.known[peer] = struct{}{}
				}
				m.mu.Unlock()
				return sc.cgroup
			}
		}
		for _, sc := range mine {
			if _, ok := sc.hosts[parent]; ok {
				return ""
			}
		}
		seen[parent] = true
		cur = parent
	}
	return m.viaLineage(peer, mine, unproven)
}

// viaLineage settles a peer the parent walk could not follow, such as the child
// of a double fork that was moved to launchd. The Endpoint Security extension,
// when it runs, names the session whose launcher the peer descends from, the
// nearest one when sessions are nested; without it the walk's answer, the
// first session, stands. A peer the walk proved the user's own or a session's
// never gets here, so nothing is asked about it.
func (m *macScopes) viaLineage(peer procRef, mine []*macSession, unproven string) string {
	roots := make([]procRef, len(mine))
	for i, sc := range mine {
		roots[i] = sc.launcher
	}
	root, ok := m.lineage.nearest(peer, roots)
	if !ok {
		return unproven
	}
	for _, sc := range mine {
		if sc.launcher == root {
			m.mu.Lock()
			if len(sc.known) < maxKnownPerSession {
				sc.known[peer] = struct{}{}
			}
			m.mu.Unlock()
			return sc.cgroup
		}
	}
	return unproven
}

// pin reads pid with its start time and PID version.
func (m *macScopes) pin(pid int) (procRef, bool) {
	for range statRetries {
		if i, err := m.table.Info(pid); err == nil {
			return i.ref(pid), true
		}
	}
	return procRef{}, false
}

// parent returns the parent of cur. top reports that cur has no parent below
// launchd. ok is false when the parent cannot be pinned: the table is
// unreadable, cur is no longer the process it was, or the parent exited or
// changed between the reads on every try.
func (m *macScopes) parent(cur procRef) (p procRef, top, ok bool) {
	for range statRetries {
		ci, err := m.table.Info(cur.pid)
		if err != nil || ci.ref(cur.pid) != cur {
			continue
		}
		if ci.PPID <= 1 {
			return procRef{}, true, true
		}
		pi, err := m.table.Info(ci.PPID)
		if err != nil {
			continue
		}
		if again, err := m.table.Info(cur.pid); err != nil || again.PPID != ci.PPID {
			continue
		}
		return pi.ref(ci.PPID), false, true
	}
	return procRef{}, false, false
}

// ancestors returns the processes above p up to, and not including, launchd. It
// fails when the chain cannot be read all the way: a partial set would turn the
// user's own processes into agents without saying why.
func (m *macScopes) ancestors(p procRef) (map[procRef]struct{}, error) {
	out := map[procRef]struct{}{}
	for range macMaxDepth {
		parent, top, ok := m.parent(p)
		if !ok {
			return nil, errors.New("the launcher's parent processes cannot be read down to launchd")
		}
		if top {
			return out, nil
		}
		if _, dup := out[parent]; dup {
			return nil, errors.New("the launcher's parent processes form a loop")
		}
		out[parent] = struct{}{}
		p = parent
	}
	return nil, errors.New("the launcher's parent processes are nested too deep to read")
}

// macLauncher identifies the registering process with the audit token, which
// names its PID version, and checks it against the process table.
func (m *macScopes) macLauncher(conn control.Conn, peer control.Peer) (procRef, error) {
	start, err := parseMacStart(peer.Start)
	if err != nil {
		return procRef{}, ErrNoLauncher
	}
	tok, err := m.peerToken(conn)
	if err != nil || tok.pid() != peer.PID {
		return procRef{}, ErrNoLauncher
	}
	ref := procRef{peer.PID, start, tok.pidVersion()}
	if cur, ok := m.pin(peer.PID); !ok || cur != ref {
		return procRef{}, ErrNoProcessTable
	}
	return ref, nil
}

// macSessionExt serves session.register and session.end for macOS and leaves
// every other operation to the broker's own extension.
type macSessionExt struct {
	m    *macScopes
	s    *Sessions
	next control.Extension
}

func (e *macSessionExt) Handle(ctx context.Context, conn control.Conn, peer control.Peer, res callerkind.Result, raw []byte) bool {
	op, ok := brokerapi.OpOf(raw)
	if !ok || (op != brokerapi.OpSessionRegister && op != brokerapi.OpSessionEnd) {
		return e.next.Handle(ctx, conn, peer, res, raw)
	}
	var resp brokerapi.Response
	req, err := brokerapi.Decode(raw)
	switch {
	case err != nil:
		resp = fail(brokerapi.CodeBadRequest, exitcode.UserError, err)
	case op == brokerapi.OpSessionRegister:
		resp = e.register(conn, peer, res, req.Session.ID, req.Session.Cgroup)
	default:
		resp = e.end(peer, req.Session.ID)
	}
	b, _ := json.Marshal(resp)
	_, _ = conn.Write(append(b, '\n'))
	return true
}

// register pins the launcher by audit token, records the session with the
// launcher's own ancestry as the user's side, and returns the ticket. An agent
// session cannot register another.
func (e *macSessionExt) register(conn control.Conn, peer control.Peer, res callerkind.Result, id, cgroup string) brokerapi.Response {
	if res.Kind == callerkind.Agent {
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, errors.New("an agent session cannot start another"))
	}
	if cgroup != "" {
		return fail(brokerapi.CodeBadRequest, exitcode.UserError, errors.New("a macOS session names no control group"))
	}
	launcher, err := e.m.macLauncher(conn, peer)
	if err != nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	hosts, err := e.m.ancestors(launcher)
	if err != nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	// A launcher whose parent is launchd has no terminal to record as the user's
	// side, so every process of the user would count as an agent.
	if len(hosts) == 0 {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errors.New("keylatch run --agent must run from a terminal session"))
	}
	ticket, l, err := e.s.RegisterFor(peerWithMicros(peer, launcher), id, macScope(peer.UID, id))
	if err != nil {
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, err)
	}
	sc := &macSession{uid: peer.UID, cgroup: macScope(peer.UID, id), launcher: launcher, hosts: hosts, known: map[procRef]struct{}{}}
	e.m.mu.Lock()
	for k := range e.m.sessions {
		if !e.m.live(k) {
			delete(e.m.sessions, k)
		}
	}
	e.m.sessions[id] = sc
	e.m.mu.Unlock()
	return brokerapi.Response{OK: true, Session: &brokerapi.SessionInfo{ID: id, Ticket: ticket, PID: l.PID, Start: l.Start}}
}

// end forgets the session. Only the launcher that registered it may end it.
func (e *macSessionExt) end(peer control.Peer, id string) brokerapi.Response {
	start, err := parseMacStart(peer.Start)
	if err != nil {
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, ErrNoLauncher)
	}
	if !e.s.EndBy(peerWithMicros(peer, procRef{start: start}), id) {
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, fmt.Errorf("only the launcher that registered session %s can end it", id))
	}
	e.m.mu.Lock()
	delete(e.m.sessions, id)
	e.m.mu.Unlock()
	return brokerapi.Response{OK: true}
}

// peerWithMicros returns peer with its start time in the whole microseconds the
// session table keeps.
func peerWithMicros(p control.Peer, r procRef) control.Peer {
	p.Start = strconv.FormatUint(r.start, 10)
	return p
}
