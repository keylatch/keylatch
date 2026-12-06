package broker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
)

// ErrProviderNoBrokerConfig is returned when a provider has no broker
// configuration (e.g. no strategy registered for it).
var ErrProviderNoBrokerConfig = errors.New("broker: provider has no broker configuration")

// dryRunExchange simulates a token exchange for provider and command without
// calling the provider endpoint or mutating the cache.
//
// It:
//  1. Looks up the registered strategy for provider.
//  2. Derives scopes from the command string using simple prefix heuristics.
//  3. Reports the policy decision as PolicyNotEvaluated: dry-run does not
//     consult the policy engine, so it never claims "allow".
//  4. Emits a BrokerDryRunRequested audit event.
//  5. Returns a DryRunResult.
//
// Returns ErrProviderNoBrokerConfig if the provider has no registered strategy.
func dryRunExchange(b *BrokerImpl, provider, command string) (*DryRunResult, error) {
	if _, ok := b.strategies[provider]; !ok {
		return nil, fmt.Errorf("%w: %s", ErrProviderNoBrokerConfig, provider)
	}

	scopes := deriveScopesFromCommand(provider, command)

	// The policy engine is not consulted, so the decision is not evaluated.
	decision := PolicyNotEvaluated
	reason := "policy not evaluated"

	// Emit audit event.
	if b.auditEmitter != nil {
		ev := audit.Event{
			Action:  ActionBrokerDryRunRequested,
			Outcome: audit.OutcomeOK,
			Extra: map[string]any{
				"provider":        provider,
				"command":         command,
				"scopes_count":    len(scopes),
				"policy_decision": decision,
			},
		}
		// A dry run reads no credential and decides nothing, so an event that
		// cannot be written does not refuse it.
		_ = b.auditEmitter.Emit(context.Background(), ev)
	}

	return &DryRunResult{
		Provider:        provider,
		ScopesRequested: scopes,
		ScopedTokenTTL:  time.Hour, // fixed report value, not read from the provider template
		PolicyDecision:  decision,
		Reason:          reason,
	}, nil
}

// deriveScopesFromCommand derives a list of scopes that a command would
// request from a provider. The heuristic is intentionally simple:
//
//   - If the command is blank, return a single wildcard scope.
//   - Otherwise, convert the command's first word to a provider-prefixed scope
//     (e.g. "openrouter" + "chat" → "openrouter.chat").
func deriveScopesFromCommand(provider, command string) []string {
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return []string{provider + ".*"}
	}
	// Take the first word (binary name or sub-command) as the scope action.
	action := parts[0]
	// Strip any path prefix.
	if idx := strings.LastIndexAny(action, "/\\"); idx >= 0 {
		action = action[idx+1:]
	}
	// Normalise: lowercase, strip extension.
	action = strings.ToLower(action)
	action = strings.TrimSuffix(action, ".exe")
	action = strings.TrimSuffix(action, ".sh")

	return []string{fmt.Sprintf("%s.%s", provider, action)}
}

// PolicyNotEvaluated is the PolicyDecision a dry run reports: the policy
// engine was not consulted, so the result is neither "allow" nor "deny".
const PolicyNotEvaluated = "not_evaluated"

// Audit event action names for dry-run operations.
const (
	// ActionBrokerDryRunRequested is emitted when a dry-run exchange is requested.
	ActionBrokerDryRunRequested = "broker.dry_run_requested"
)
