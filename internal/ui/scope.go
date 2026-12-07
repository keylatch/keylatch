// Package ui provides the HTTP server and handler infrastructure for the
// keylatch local browser UI.
package ui

import "errors"

// UISessionScope defines what operations the UI session is permitted to perform.
// The scope is fixed at server startup. The default of `keylatch ui` is
// ScopeStatusOnly (the "read" scope); every wider scope needs a person to
// approve at startup, and an LLM session is always held to ScopeStatusOnly.
type UISessionScope int

const (
	// ScopeStatusOnly: serves the pages, /health, /metrics, /__bootstrap,
	// /api/csrf and GET /api/status. No other /api/ or /v1/ route is mounted;
	// they answer 404.
	ScopeStatusOnly UISessionScope = iota

	// ScopeSetup: ScopeStatusOnly plus /api/settings, /api/connections (and
	// /clear and /{name}), /api/password-managers, /api/pm-browse, /api/doctor,
	// /api/runtime/doctor/, /api/approvals, the backend routes under
	// /api/backend/, and under /v1/: health, status, connections, approvals,
	// config/experimental, bootstrap, backends, providers, connect, agent/setup
	// and health/readiness. Approvals cannot be decided and the gateway and
	// token routes are not mounted.
	ScopeSetup

	// ScopeAdmin: ScopeSetup plus deciding approvals and the gateway routes
	// under /api/gateway/ other than minting a token.
	ScopeAdmin

	// ScopeTokenMinting: ScopeAdmin plus POST /api/gateway/tokens. Requested
	// with --scope=token-minting, or granted to the desktop sidecar.
	ScopeTokenMinting
)

// ErrScopeInsufficient is returned when an operation requires a higher scope.
var ErrScopeInsufficient = errors.New("ui: operation not permitted for current session scope")

// ScopeFilter returns true if the given scope is sufficient for the required minimum scope.
func ScopeFilter(have, need UISessionScope) bool {
	return have >= need
}

// String returns a human-readable scope label.
func (s UISessionScope) String() string {
	switch s {
	case ScopeStatusOnly:
		return "status-only"
	case ScopeSetup:
		return "setup"
	case ScopeAdmin:
		return "admin"
	case ScopeTokenMinting:
		return "token-minting"
	default:
		return "unknown"
	}
}

// ParseScope parses a scope string from CLI flags.
func ParseScope(s string) (UISessionScope, error) {
	switch s {
	case "status-only", "read":
		return ScopeStatusOnly, nil
	case "setup":
		return ScopeSetup, nil
	case "admin":
		return ScopeAdmin, nil
	case "token-minting":
		return ScopeTokenMinting, nil
	default:
		return ScopeStatusOnly, errors.New("ui: unknown scope: " + s)
	}
}
