//go:build darwin

package brokerd

import "github.com/keylatch/keylatch/internal/control"

// bindSessions makes the session table classify by public ancestry: it stamps
// every identified peer with the scope of the session whose launcher it
// descends from, and returns the wrapper that serves session registration and
// ending with the launcher pinned by audit token.
func bindSessions(cfg *Config, s *Sessions) func(control.Extension) control.Extension {
	table := newProcTable()
	m := newMacScopes(table, s.registered, darwinSystem{}.PeerToken)
	m.lineage = newLineageSource(newLineageClient())
	s.stat = func(pid int) (int, uint64, error) {
		i, err := table.Info(pid)
		return i.PPID, i.Start, err
	}
	inner := cfg.Identify
	cfg.Identify = func(c control.Conn) (*Identity, error) {
		id, err := inner(c)
		if err != nil {
			return nil, err
		}
		id.Cgroup = m.peerScope(c, id)
		return id, nil
	}
	return func(next control.Extension) control.Extension { return &macSessionExt{m: m, s: s, next: next} }
}

// peerScope returns the scope to stamp on an identified peer.
func (m *macScopes) peerScope(c control.Conn, id *Identity) string {
	start, err := parseMacStart(id.Start)
	tok, terr := m.peerToken(c)
	proven := err == nil && terr == nil && tok.pid() == id.PID
	return m.scope(id.UID, procRef{id.PID, start, tok.pidVersion()}, proven)
}

// registered reports whether the session id is in the table and live.
func (s *Sessions) registered(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scopes[id]
	if ok && s.live(sc) {
		s.use(sc.id)
		return true
	}
	return false
}
