package brokerd

import "sync"

// Bounds of the connections waiting for their first bytes.
const (
	primeSlots      = 64
	primePerSession = 8
)

// waiting counts the connections waiting for their first bytes, in all and
// per logon session.
type waiting struct {
	mu      sync.Mutex
	all     int
	session map[uint32]int
}

func newWaiting() *waiting { return &waiting{session: map[uint32]int{}} }

func (w *waiting) take(session uint32) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.all >= primeSlots || w.session[session] >= primePerSession {
		return false
	}
	w.all++
	w.session[session]++
	return true
}

func (w *waiting) give(session uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.all--
	if w.session[session]--; w.session[session] <= 0 {
		delete(w.session, session)
	}
}
