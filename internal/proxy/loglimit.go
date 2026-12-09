package proxy

import (
	"sync"
	"time"
)

// DefaultLogInterval is how often one kind of refusal or failure is logged.
const DefaultLogInterval = time.Minute

// LogLimiter lets a message through at most once per interval for each key,
// so a guest that retries in a loop cannot flood the host log. The zero value
// is ready to use and allows one message per DefaultLogInterval.
type LogLimiter struct {
	// Interval is the minimum time between two messages with the same key.
	Interval time.Duration
	// Now is a test seam for the clock; nil selects time.Now.
	Now func() time.Time

	mu   sync.Mutex
	last map[string]time.Time
}

// Allow reports whether a message for key may be logged now, and counts it.
func (l *LogLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	interval := l.Interval
	if interval <= 0 {
		interval = DefaultLogInterval
	}
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	t := now()
	if prev, ok := l.last[key]; ok && t.Sub(prev) < interval {
		return false
	}
	if l.last == nil {
		l.last = map[string]time.Time{}
	}
	l.last[key] = t
	return true
}
