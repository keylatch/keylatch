package brokerd

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/control"
)

const (
	// SessionTTL bounds how long a registered agent scope and its ticket count.
	SessionTTL = 24 * time.Hour
	// MaxSessionsPerUser bounds the scopes one user can register.
	MaxSessionsPerUser = 64
	scopePrefix        = "keylatch-agent-"
	scopeSuffix        = ".scope"
	// maxKnownPerSession bounds the processes remembered per session.
	maxKnownPerSession = 4096
	// maxAncestry bounds the parent walk at the kernel's largest pid_max.
	maxAncestry = 1 << 22
	// statRetries is how often a read that raced with a process exit is repeated.
	statRetries = 3
)

// ErrBadScope means a registration names a control group the caller may not claim.
var ErrBadScope = errors.New("brokerd: the control group is not a keylatch agent scope in the caller's own user slice")

// ErrNoLauncher means the registering process has no usable pid and start time.
var ErrNoLauncher = errors.New("brokerd: the registering process cannot be identified")

// ErrSessionExists means a registration names a session id that is still live;
// registering again would repoint that session's scope.
var ErrSessionExists = errors.New("brokerd: the agent session is already registered")

// procKey identifies one process for as long as its pid is not reused.
type procKey struct {
	pid   int
	start uint64
}

type registeredScope struct {
	id      string
	uid     uint32
	cgroup  string
	expires time.Time
	// pid and start identify the launcher that registered the scope. A client
	// that holds the ticket checks that process is among its ancestors.
	pid   int
	start uint64
	// known are processes that were seen in the scope or below the launcher. A
	// process that later leaves the scope and loses its parent stays an agent.
	known map[procKey]struct{}
}

// Launcher identifies the process that registered a scope.
type Launcher struct {
	PID   int
	Start uint64
}

// Sessions is the table of agent scopes the launcher registered. A peer is an
// agent when its control group is inside a registered scope, when it descends
// from the pinned launcher (a process can move itself to another cgroup the
// user manager delegates, but not out of its own ancestry), or when it was seen
// as an agent before. Registering a scope can only make processes more
// restricted, never less, so it needs no presence.
type Sessions struct {
	key []byte
	now func() time.Time
	// stat returns a process's parent and start time; tests replace it.
	stat func(pid int) (ppid int, start uint64, err error)
	// blind is set when the daemon cannot read other users' processes (hidepid),
	// so no ancestry can be proven.
	blind bool

	mu     sync.Mutex
	scopes map[string]registeredScope
}

// NewSessions returns an empty table. key signs the tickets it issues.
func NewSessions(key []byte, now func() time.Time) *Sessions {
	if now == nil {
		now = time.Now
	}
	s := &Sessions{key: key, now: now, stat: readProcStat, scopes: map[string]registeredScope{}}
	if runtime.GOOS == "linux" {
		if _, _, err := s.stat(1); err != nil {
			s.blind = true
			slog.Warn("brokerd: this daemon cannot read other users' processes in /proc (hidepid); process ancestry cannot be proven, so every process of a user with a launched agent session is treated as an agent", "error", err)
		}
	}
	return s
}

// Register records the transient scope keylatch-agent-<id>.scope for uid and
// returns the daemon-signed ticket the harness carries. The scope must live in
// the caller's own user slice, so a user can only claim their own processes.
func (s *Sessions) Register(uid uint32, id, cgroup string) (string, error) {
	return s.register(uid, id, cgroup, Launcher{})
}

// RegisterFor is Register for the process p, which becomes the session's pinned
// launcher in the same step. It refuses a peer without a usable pid and start
// time: such a session could never be ended or traced.
func (s *Sessions) RegisterFor(p control.Peer, id, cgroup string) (string, Launcher, error) {
	start, err := strconv.ParseUint(p.Start, 10, 64)
	if err != nil || start == 0 || p.PID <= 0 {
		return "", Launcher{}, ErrNoLauncher
	}
	l := Launcher{PID: p.PID, Start: start}
	ticket, err := s.register(p.UID, id, cgroup, l)
	return ticket, l, err
}

func (s *Sessions) register(uid uint32, id, cgroup string, l Launcher) (string, error) {
	if !strings.HasSuffix(cgroup, "/"+scopePrefix+id+scopeSuffix) ||
		!strings.Contains(cgroup, "/user-"+uidString(uid)+".slice/") ||
		strings.Contains(cgroup, "..") {
		return "", ErrBadScope
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, sc := range s.scopes {
		switch {
		case !s.live(sc):
			delete(s.scopes, k)
		case sc.uid == uid:
			n++
		}
	}
	if _, exists := s.scopes[id]; exists {
		return "", ErrSessionExists
	}
	if n >= MaxSessionsPerUser {
		return "", fmt.Errorf("brokerd: %d agent sessions are already registered; end one first", MaxSessionsPerUser)
	}
	exp := s.now().Add(SessionTTL)
	s.scopes[id] = registeredScope{id: id, uid: uid, cgroup: cgroup, expires: exp, pid: l.PID, start: l.Start, known: map[procKey]struct{}{}}
	return s.ticket(id, uid, exp), nil
}

// Bind records which launcher process registered the scope id. The first
// binding wins.
func (s *Sessions) Bind(uid uint32, id string, l Launcher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sc, ok := s.scopes[id]; ok && sc.uid == uid && sc.pid == 0 {
		sc.pid, sc.start = l.PID, l.Start
		s.scopes[id] = sc
	}
}

// EndBy forgets scope id when p is the launcher that registered it, matched by
// pid and start time. Any other same-user process, an agent in the scope
// included, is refused.
func (s *Sessions) EndBy(p control.Peer, id string) bool {
	start, err := strconv.ParseUint(p.Start, 10, 64)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scopes[id]
	if !ok || sc.uid != p.UID || sc.pid == 0 || sc.pid != p.PID || sc.start != start {
		return false
	}
	delete(s.scopes, id)
	return true
}

// End forgets a scope the same user registered, whoever asks.
//
// Deprecated: use EndBy; End lets an agent end its own scope.
func (s *Sessions) End(uid uint32, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sc, ok := s.scopes[id]; ok && sc.uid == uid {
		delete(s.scopes, id)
	}
}

// InAgentScope reports whether cgroup is a live registered agent scope or below
// one. The cgroup alone proves nothing about a process that moved itself out of
// it; AgentPeer is the classifier for a connected peer.
func (s *Sessions) InAgentScope(cgroup string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sc := range s.scopes {
		if s.live(sc) && inScope(cgroup, sc.cgroup) {
			return true
		}
	}
	return false
}

func inScope(cgroup, scope string) bool {
	return cgroup == scope || strings.HasPrefix(cgroup, scope+"/")
}

// uidOfCgroup returns the user whose slice cgroup lives in. An unprivileged
// process cannot leave its own user slice, so the slice names its owner even
// after the process left the agent scope.
func uidOfCgroup(cgroup string) (uint32, bool) {
	_, rest, ok := strings.Cut(cgroup, "/user-")
	if !ok {
		return 0, false
	}
	n, _, ok := strings.Cut(rest, ".slice")
	if !ok {
		return 0, false
	}
	uid, err := strconv.ParseUint(n, 10, 32)
	return uint32(uid), err == nil
}

// live reports whether sc still classifies: it has not expired, or its pinned
// launcher is still running. A session never lapses under a running launcher.
func (s *Sessions) live(sc registeredScope) bool {
	if !s.now().After(sc.expires) {
		return true
	}
	if sc.pid == 0 {
		return false
	}
	_, start, err := s.stat(sc.pid)
	switch {
	case err == nil:
		return start == sc.start
	case s.blind:
		return true
	}
	return !errors.Is(err, fs.ErrNotExist)
}

// AgentPeer reports whether the process pid, running in cgroup, is an agent:
//   - it is in a live registered scope,
//   - it descends from a session's pinned launcher (pid and start time checked
//     at every step) or from a process already seen as an agent,
//   - or it was seen as an agent before, so a process that left the scope and
//     lost its parent stays one,
//   - or its lineage cannot be proven while its user has a session with a
//     pinned launcher: the walk hit its depth bound, a loop, a parent that kept
//     changing or exiting, an unreadable /proc entry, or /proc is hidden from
//     the daemon (hidepid). Unproven counts as an agent, never as a host.
//
// A process proven to descend from no launcher is not an agent here.
func (s *Sessions) AgentPeer(pid int, cgroup string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var live []registeredScope
	for _, sc := range s.scopes {
		if s.live(sc) {
			live = append(live, sc)
		}
	}
	self, haveSelf := s.pin(pid)
	for _, sc := range live {
		if inScope(cgroup, sc.cgroup) {
			s.remember(sc, self, haveSelf)
			return true
		}
	}
	unproven := func() bool {
		uid, ok := uidOfCgroup(cgroup)
		if !ok {
			return false
		}
		for _, sc := range live {
			if sc.uid == uid && sc.pid != 0 {
				return true
			}
		}
		return false
	}
	if s.blind || !haveSelf {
		return unproven()
	}
	match := func(k procKey) (registeredScope, bool) {
		for _, sc := range live {
			if _, ok := sc.known[k]; ok || (sc.pid != 0 && k == procKey{sc.pid, sc.start}) {
				return sc, true
			}
		}
		return registeredScope{}, false
	}
	for _, sc := range live {
		if _, ok := sc.known[self]; ok {
			return true
		}
	}
	cur, seen := pid, map[int]bool{pid: true}
	for range maxAncestry {
		parent, top, ok := s.parent(cur)
		if !ok || seen[parent.pid] {
			return unproven()
		}
		if top {
			return false
		}
		if sc, hit := match(parent); hit {
			s.remember(sc, self, true)
			return true
		}
		seen[parent.pid] = true
		cur = parent.pid
	}
	return unproven()
}

func (s *Sessions) remember(sc registeredScope, k procKey, ok bool) {
	if ok && len(sc.known) < maxKnownPerSession {
		sc.known[k] = struct{}{}
	}
}

// pin returns pid with its start time.
func (s *Sessions) pin(pid int) (procKey, bool) {
	for range statRetries {
		if _, st, err := s.stat(pid); err == nil {
			return procKey{pid, st}, true
		}
	}
	return procKey{}, false
}

// parent returns pid's parent with its start time. top reports that pid has no
// parent below init. ok is false when the parent cannot be pinned: /proc is
// unreadable, or the parent exited or changed between the reads on every try.
func (s *Sessions) parent(pid int) (k procKey, top, ok bool) {
	for range statRetries {
		ppid, _, err := s.stat(pid)
		if err != nil {
			continue
		}
		if ppid <= 1 {
			return procKey{}, true, true
		}
		_, st, err := s.stat(ppid)
		if err != nil {
			continue
		}
		if again, _, err := s.stat(pid); err != nil || again != ppid {
			continue
		}
		return procKey{ppid, st}, false, true
	}
	return procKey{}, false, false
}

// readProcStat reads a process's parent pid and start time from /proc.
func readProcStat(pid int) (int, uint64, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, 0, err
	}
	return parseProcStat(string(b))
}

func parseProcStat(stat string) (int, uint64, error) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, 0, errors.New("brokerd: malformed /proc stat")
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 20 {
		return 0, 0, errors.New("brokerd: short /proc stat")
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return 0, 0, err
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	return ppid, start, err
}

func (s *Sessions) ticket(id string, uid uint32, exp time.Time) string {
	body := id + "." + strconv.FormatInt(exp.Unix(), 10)
	return body + "." + s.mac(body, uid)
}

func (s *Sessions) mac(body string, uid uint32) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte("keylatch/ticket/v1\x00" + uidString(uid) + "\x00" + body))
	return hex.EncodeToString(m.Sum(nil))
}

// VerifyTicket reports whether raw is an unexpired ticket this daemon issued to
// the peer's user and whose session is still registered.
func (s *Sessions) VerifyTicket(raw string, p control.Peer) bool {
	_, ok := s.Lookup(raw, p.UID)
	return ok
}

// Lookup returns the session a ticket belongs to when the ticket is genuine,
// unexpired, issued to uid and its session is still registered.
func (s *Sessions) Lookup(raw string, uid uint32) (Launcher, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Launcher{}, false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || s.now().Unix() > exp {
		return Launcher{}, false
	}
	if !hmac.Equal([]byte(parts[2]), []byte(s.mac(parts[0]+"."+parts[1], uid))) {
		return Launcher{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scopes[parts[0]]
	if !ok || sc.uid != uid {
		return Launcher{}, false
	}
	return Launcher{PID: sc.pid, Start: sc.start}, true
}
