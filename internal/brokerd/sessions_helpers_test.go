package brokerd

// Register records a session for uid without a pinned launcher, the way tests
// need to build a table; the daemon always registers through RegisterFor.
func (s *Sessions) Register(uid uint32, id, cgroup string) (string, error) {
	return s.register(uid, id, cgroup, Launcher{})
}

// Bind pins l as the launcher of an unbound session.
func (s *Sessions) Bind(uid uint32, id string, l Launcher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sc, ok := s.scopes[id]; ok && sc.uid == uid && sc.pid == 0 {
		sc.pid, sc.start = l.PID, l.Start
		s.scopes[id] = sc
	}
}
