package api

import (
	"net/http"

	"github.com/keylatch/keylatch/internal/llmcontext"
)

// StatusHandler handles GET /api/status.
type StatusHandler struct {
	Scope string
	Demo  bool
	Env   llmcontext.Lookup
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
	writeJSON(w, resp)
}
