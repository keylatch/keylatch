// Package policy implements the keylatch policy engine.
// runtime_enum.go defines the closed set of valid runtime modes and
// provides a parser that rejects unknown names.
package policy

import "fmt"

// RuntimeMode is the canonical type for execution mode values.
type RuntimeMode string

const (
	// RuntimeGateway gives the child a gateway session token.
	RuntimeGateway RuntimeMode = "gateway"
	// RuntimePlaceholder gives the child placeholders the daemon's proxy
	// replaces toward the connection's own hosts.
	RuntimePlaceholder RuntimeMode = "placeholder"
	// RuntimeAdapter gives the child a session token for a protocol adapter
	// that authenticates upstream.
	RuntimeAdapter RuntimeMode = "adapter"
	// RuntimeMinted is a scoped credential minted for the command and revoked
	// when it exits.
	RuntimeMinted RuntimeMode = "minted"
	// RuntimeContained gives the child the real value inside the Keylatch
	// sandbox.
	RuntimeContained RuntimeMode = "contained"
	// RuntimeRaw hands an uncontained value to a human at a terminal. It is
	// internal and only a human caller may be given it.
	RuntimeRaw RuntimeMode = "raw"
)

// ValidateRuntimeMode returns nil for a valid runtime mode and a descriptive
// error for an unknown string.
func ValidateRuntimeMode(s string) error {
	switch RuntimeMode(s) {
	case RuntimeGateway, RuntimePlaceholder, RuntimeAdapter, RuntimeMinted, RuntimeContained, RuntimeRaw:
		return nil
	}
	return fmt.Errorf("runtime %q is not a valid runtime mode; valid values: gateway, placeholder, adapter, minted, contained", s)
}
