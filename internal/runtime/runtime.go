// Package runtime defines RuntimeMode for keylatch credential access control.
// The runtime modes are gateway, placeholder, adapter, minted and contained.
package runtime

// RuntimeMode identifies how the CLI interacts with credentials.
type RuntimeMode string

const (
	// RuntimeGateway gives the child a session token for the gateway; the
	// provider key stays in the gateway.
	RuntimeGateway RuntimeMode = "gateway"
	// RuntimePlaceholder gives the child placeholders that the daemon's proxy
	// replaces with the real value toward the connection's own hosts.
	RuntimePlaceholder RuntimeMode = "placeholder"
	// RuntimeAdapter gives the child a session token for a protocol adapter
	// (a database, a credential helper) that authenticates upstream.
	RuntimeAdapter RuntimeMode = "adapter"
	// RuntimeMinted runs the command with a short-lived credential minted for
	// it and revoked when it exits.
	RuntimeMinted RuntimeMode = "minted"
	// RuntimeContained runs the command in a Keylatch sandbox with the real
	// value in its environment. It is never selected on its own.
	RuntimeContained RuntimeMode = "contained"
	// RuntimeRaw hands an uncontained value to a human at a terminal. It is
	// internal: no flag, template or request selects it, and nothing serves it.
	RuntimeRaw RuntimeMode = "raw"
)

// AllModes is the closed set of user-facing runtime modes, used by the matrix
// builder in tests. A new constant MUST be added here; failing to do so breaks
// TestRuntimeMatrixComplete.
var AllModes = []RuntimeMode{
	RuntimeGateway,
	RuntimePlaceholder,
	RuntimeAdapter,
	RuntimeMinted,
	RuntimeContained,
}

// IsRawCredentialMode reports whether m injects a raw provider credential
// directly into the child process environment, as opposed to the gateway and
// placeholder modes where the child only ever receives a scoped keylatch
// session token or a placeholder and never sees the actual secret value.
//
// This is the exact boundary internal/cli's RequireVerifiedSession uses to
// decide whether a command needs positive session corroboration before
// proceeding: gateway mode gives an unverified or spoofed session nothing of
// value, so it is left unrestricted; minted mode hands over a real credential,
// so that path fails closed by default.
//
// Unrecognized mode strings return false: DispatchRunner has no driver
// registered for an unknown mode, so no credential of any shape reaches the
// child regardless; the mode validation (isKnownMode in internal/cli) is what
// surfaces a clear error for a mistyped --runtime value instead of a confusing
// security-block message.
func IsRawCredentialMode(m RuntimeMode) bool {
	switch m {
	case RuntimeMinted:
		return true
	default:
		return false
	}
}
