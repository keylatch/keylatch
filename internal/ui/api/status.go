package api

import (
	"net/http"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/llmcontext"
)

// LoggedError is the last failure a handler reported to a person: the catalogue
// code and message only, never the cause.
type LoggedError struct {
	Code    string    `json:"code"`
	Message string    `json:"message"`
	At      time.Time `json:"at"`
}

// ErrorLog remembers the last failure for the status API, which the tray shows.
// A nil *ErrorLog drops what it is given.
type ErrorLog struct {
	mu   sync.Mutex
	last *LoggedError
}

// Record stores a failure, replacing the one before it.
func (l *ErrorLog) Record(code, message string) { l.RecordAt(code, message, time.Now()) }

// RecordAt is Record for a failure that happened at a given time.
func (l *ErrorLog) RecordAt(code, message string, at time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.last = &LoggedError{Code: code, Message: message, At: at.UTC()}
}

// errorFreshness is how long a failure stays the "last error": an old one that
// nothing has repeated no longer describes the machine.
const errorFreshness = 5 * time.Minute

// Clear forgets the last failure. A step that then works calls it, so the tray
// stops showing an error that is over.
func (l *ErrorLog) Clear() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.last = nil
}

// Last returns the most recent failure, or nil when there has been none or it is
// older than a few minutes.
func (l *ErrorLog) Last() *LoggedError {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil || time.Since(l.last.At) > errorFreshness {
		return nil
	}
	c := *l.last
	return &c
}

// BrokerStatus is what the status API says about the system broker.
type BrokerStatus struct {
	// Installed is whether the broker is running on this machine.
	Installed bool `json:"installed"`
	// Available is whether this machine can run it at all.
	Available bool `json:"available"`
}

// GatewayStatus is what the status API says about the gateway.
type GatewayStatus struct {
	Running bool `json:"running"`
}

// StatusHandler handles GET /api/status.
type StatusHandler struct {
	Scope string
	Demo  bool
	Env   llmcontext.Lookup
	// Broker reports the system broker. When it is set the response also carries
	// the gateway state and the last error, for the tray; a status-only session
	// leaves all three out.
	Broker func() BrokerStatus
	// Gateway reports whether the gateway is running; nil reads as stopped.
	Gateway func() bool
	// Errors is where handlers record the failures the tray shows.
	Errors *ErrorLog
}

func (h *StatusHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	resp := map[string]interface{}{
		"ok":    true,
		"scope": h.Scope,
		"demo":  h.Demo,
	}
	if h.Demo {
		resp["demo_banner"] = "Demo mode — no real credentials are stored"
	}
	if h.Broker != nil {
		resp["broker"] = h.Broker()
		resp["gateway"] = GatewayStatus{Running: h.Gateway != nil && h.Gateway()}
		if last := h.Errors.Last(); last != nil {
			resp["last_error"] = last
		}
	}
	writeJSON(w, resp)
}
