package gatewayctl

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/presence"
)

// approvalWait bounds the platform prompt; the UI server's write timeout is 60s.
const approvalWait = 50 * time.Second

// BackendHandler serves /api/backend and /api/backend/check. It sits behind
// the session and CSRF middleware.
func (s *Service) BackendHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/backend" && r.Method == http.MethodGet:
			name, err := s.opts.Backends.Current(r.Context())
			if err != nil {
				fail(w, err)
				return
			}
			reply(w, http.StatusOK, map[string]string{"backend": name})
		case r.URL.Path == "/api/backend" && r.Method == http.MethodPut:
			var req struct {
				Backend string `json:"backend"`
				Replace string `json:"replace,omitempty"`
			}
			if !decode(w, r, &req) {
				return
			}
			if err := s.ChooseBackend(r.Context(), req.Backend, req.Replace); err != nil {
				fail(w, err)
				return
			}
			reply(w, http.StatusOK, map[string]any{"ok": true, "backend": req.Backend})
		case r.URL.Path == "/api/backend/check" && r.Method == http.MethodPost:
			name, _ := s.opts.Backends.Current(r.Context())
			if err := s.opts.Backends.Check(r.Context()); err != nil {
				reply(w, http.StatusOK, map[string]any{"ok": false, "backend": name, "error": clip(err.Error())})
				return
			}
			reply(w, http.StatusOK, map[string]any{"ok": true, "backend": name})
		default:
			http.NotFound(w, r)
		}
	})
}

// GatewayHandler serves /api/gateway and below. It sits behind the session and
// CSRF middleware and is mounted only for sessions that may administer.
func (s *Service) GatewayHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimSuffix(r.URL.Path, "/")
		switch {
		case path == "/api/gateway" && r.Method == http.MethodGet:
			reply(w, http.StatusOK, s.Status())
		case path == "/api/gateway/start" && r.Method == http.MethodPost:
			st, err := s.Start(r.Context())
			respondStatus(w, st, err)
		case path == "/api/gateway/stop" && r.Method == http.MethodPost:
			st, err := s.Stop(r.Context())
			respondStatus(w, st, err)
		case path == "/api/gateway/capabilities" && r.Method == http.MethodGet:
			caps, err := s.Capabilities(r.Context())
			if err != nil {
				fail(w, err)
				return
			}
			reply(w, http.StatusOK, map[string]any{"capabilities": caps})
		case path == "/api/gateway/tokens" && r.Method == http.MethodGet:
			toks, err := s.Tokens()
			if err != nil {
				fail(w, err)
				return
			}
			reply(w, http.StatusOK, map[string]any{"tokens": toks})
		case path == "/api/gateway/tokens" && r.Method == http.MethodPost:
			var req IssueRequest
			if !decode(w, r, &req) {
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), approvalWait)
			defer cancel()
			issued, err := s.Issue(ctx, req)
			if err != nil {
				fail(w, err)
				return
			}
			reply(w, http.StatusCreated, issued)
		case strings.HasPrefix(path, "/api/gateway/tokens/") && r.Method == http.MethodDelete:
			id := strings.TrimPrefix(path, "/api/gateway/tokens/")
			if id == "" || strings.Contains(id, "/") {
				http.NotFound(w, r)
				return
			}
			if err := s.Revoke(r.Context(), id); err != nil {
				fail(w, err)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
}

func respondStatus(w http.ResponseWriter, st GatewayStatus, err error) {
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, st)
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return false
	}
	return true
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

const maxErrorLen = 400

// clip turns an error text into one bounded line, so raw multi-line output from a backend or the gateway log never reaches the page whole.
func clip(msg string) string {
	var lines []string
	for _, l := range strings.Split(msg, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	out := strings.Join(lines, " / ")
	if r := []rune(out); len(r) > maxErrorLen {
		out = string(r[:maxErrorLen]) + "…"
	}
	return out
}

// fail maps a service error to a status and a clipped message.
func fail(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrAuditUnavailable), errors.Is(err, ErrBackendAuditUnavailable):
		status = http.StatusServiceUnavailable
	case errors.Is(err, token.ErrTokenNotFound):
		status = http.StatusNotFound
	case errors.Is(err, ErrInvalid), errors.Is(err, ErrUnknownBackend):
		status = http.StatusBadRequest
	case errors.Is(err, backend.ErrUnsupportedBackend):
		status = http.StatusUnprocessableEntity
	case errors.Is(err, ErrAlreadyRunning), errors.Is(err, ErrBackendAlreadySet):
		status = http.StatusConflict
	case errors.Is(err, ErrPresenceUnavailable), errors.Is(err, presence.ErrDenied), errors.Is(err, presence.ErrAgentTerminal), errors.Is(err, ErrNotVerified):
		status = http.StatusForbidden
	case errors.Is(err, context.DeadlineExceeded):
		status = http.StatusGatewayTimeout
	}
	msg := clip(err.Error())
	var start *StartError
	if errors.As(err, &start) {
		msg = clip(start.Reason) + "\n" + start.Log
	}
	reply(w, status, map[string]string{"error": msg})
}
