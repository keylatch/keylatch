// Package fields implements the SafeLogFields allowlist that enforces
// audit entry value-freedom.
//
// Only explicitly listed keys for each Action are passed through to the audit
// log in plaintext. All other keys are replaced with their HMAC'd form via
// the Redact function.
package fields

import (
	"fmt"

	"github.com/keylatch/keylatch/internal/audit/hmac"
)

// safeLogFieldsType maps Action strings to their allowed extra field keys.
// Only keys present in this allowlist are passed through by Redact; all other
// keys have their values replaced with HMAC(salt, value).
//
// The "audit" package Action type is imported indirectly to avoid a circular
// import. We use string keys here and accept audit.Action at the Redact boundary.
var safeLogFields = map[string][]string{
	"write":        {"version", "backend", "key_term"},
	"read":         {"version", "backend", "key_term"},
	"delete":       {"version", "backend", "caller_kind"},
	"list":         {"prefix", "count"},
	"decrypt":      {"version", "backend", "key_term"},
	"encrypt":      {"version", "backend", "key_term"},
	"revoke":       {"version"},
	"rotate":       {"new_term", "old_term"},
	"keyring_init": {"algorithm", "kek_type"},
	"kek_rotate":   {"old_kek_type", "new_kek_type", "caller_kind"},
	"term_destroy": {"term"},
	// rotated_to/rotated_from are file paths (no credential content).
	// prev_file_hmac is a chain MAC value needed for cross-file chain verification.
	"audit_rotate": {"rotated_to", "rotated_from", "prev_file_hmac"},
	"audit_verify": {"result"},
	"audit_read":   {},
	// forward-compat
	"policy_check": {"policy_id", "result"},
	// capabilities: names of the granted capabilities. accessor: HMAC of the
	// token id under the signing key, a lookup handle that cannot be used as a
	// credential (the signed token is the credential and is never logged).
	"token_issue":  {"token_type", "ttl", "capabilities", "accessor"},
	"token_revoke": {"token_type"},
	// forward-compat
	"share":    {"recipient_hmac"},
	"unshare":  {"recipient_hmac"},
	"delegate": {"delegate_type"},
	// Gateway proxy actions. path and method are recorded for custom secrets,
	// whose upstream path comes from the request; the query string never is.
	// A streamed call also records that it streamed, the bytes it sent and its
	// duration; none of them carries content. A request refused for its budget
	// names the HMAC of the actor, the connection, and the limit and window.
	"gateway_call": {"reason", "host", "error", "capability", "path", "method", "streamed", "bytes_sent", "duration_ms", "actor_hmac", "connection", "limit", "window"},
	// Proxy lifecycle actions.
	"proxy.started": {"port", "pid"},
	"proxy.stopped": {"pid", "reason"},
	// broker actions — all actor/session IDs are HMAC-hashed.
	"broker.exchange": {
		"provider", "exchange_strategy", "actor_hmac", "session_id_hmac",
		"namespace", "capability", "ttl_seconds", "scopes_count",
	},
	"broker.cache_hit": {
		"provider", "actor_hmac", "session_id_hmac",
		"capability", "cache_age_seconds", "ttl_remaining_seconds",
	},
	"broker.direct_run_credential_access": {
		"provider", "actor_hmac", "capability",
		"sandbox_profile", "masking_profile_applied",
		"budget_remaining", "ttl_seconds_used", "allowed_hosts_count",
	},
	"broker.direct_run_blocked": {
		"actor_hmac", "connection", "capability",
		"runtime_requested", "llm_session_signal", "blocked_by",
	},
	// child-env hygiene actions.
	// stripped_vars: list of KEYLATCH_* var names removed (no values).
	// In CleanEnv mode: contains ALL var names not in the allowlist (every non-
	// allowlisted variable from parent, regardless of prefix).
	// In non-CleanEnv mode: contains only the KEYLATCH_* var names that were
	// stripped (non-KEYLATCH_* vars are never touched and therefore not listed).
	// clean_env: boolean; true when --clean-env was applied.
	"child_env.filter": {"runtime", "stripped_vars", "clean_env"},
	// preserved_vars: list of var names kept in the minimal allowlist.
	// stripped_count: integer count of stripped vars.
	"child_env.clean": {"runtime", "preserved_vars", "stripped_count"},

	// sandbox actions.
	// executable: the path of the binary being sandboxed (path only, never its value).
	// executable_sha256: SHA-256 hex digest of the executable (value-free — no credentials).
	"sandbox.launched": {"provider", "runtime", "executable", "executable_sha256"},
	// expected/actual: SHA-256 hashes of the executable (not credential values).
	// reason: short string describing the refusal (e.g. "hash-mismatch").
	"sandbox.launch_refused": {"provider", "runtime", "expected", "actual", "reason"},
	// denied_paths: list of filesystem paths denied in the sandbox (no values).
	"sandbox.deny_applied": {"provider", "runtime", "denied_paths"},

	// key operations: names and the digest of the input, never key or data.
	"key.operation":     {"operation", "alg", "connection", "field", "caller_kind", "input_sha256", "reason"},
	"key.policy_change": {"change", "connection", "field", "caller_kind", "before", "after", "reason", "presence_digest"},

	// socket decisions: digests, names and counters only. argv_sha256 and
	// cwd_sha256 are SHA-256 hex digests; hosts is a list of host names.
	"run.decided": {
		"op", "verb", "connection", "runtime", "child_location", "caller_kind",
		"harness", "argv_sha256", "cwd_sha256", "hosts", "approval_id", "run_id", "reason", "sandbox_sha256",
	},
	// contained runs: counts, names and digests only.
	"contained.leak_suspected": {"run_id", "connection", "caller_kind", "files"},
	"sandbox.degraded":         {"run_id", "connection", "reason"},
	"canary.tripped":           {"run_id", "connection", "session_id_hmac", "host", "where", "caller_kind", "reason"},
	"run.exited": {
		"run_id", "op", "verb", "exit", "duration_ms", "bytes_relayed", "redactions", "reason",
	},
	"approval.requested": {"approval_id", "run_id", "connection", "runtime", "caller_kind", "reason"},
	"approval.granted":   {"approval_id", "run_id", "connection", "runtime", "caller_kind", "reason"},
	"approval.denied":    {"approval_id", "run_id", "connection", "runtime", "caller_kind", "reason"},

	// operating-mode actions.
	// ActionCanaryInjected — provider slug and session_id_hmac (no canary token value).
	"canary.injected": {"provider", "session_id_hmac"},

	// placeholder proxy actions: identifiers and counters only.
	"placeholder.misuse": {"provider", "field", "host", "where", "reason", "session_id_hmac"},
	"proxy.substituted":  {"provider", "field", "host", "count"},
	"egress.denied":      {"provider", "host", "reason"},
	"proxy.session":      {"provider", "reason", "hosts", "substitutions", "session_id_hmac"},
	// per-job egress sessions: counters, host patterns and the HMAC'd id.
	"egress.session": {"reason", "session_id_hmac", "hosts", "connections", "denied", "intercepted", "substitutions", "bytes_in", "bytes_out"},
	"egress.policy":  {"session_id_hmac", "version", "allow", "added", "removed", "closed"},
	// protocol adapter connections: names only, never a token or a password.
	"adapter.connection": {"provider", "adapter", "host", "reason", "connections", "session_id_hmac"},

	// broker dry-run action.
	// command: the binary/subcommand name requested (no credential content).
	// policy_decision: "allow", "deny" or "not_evaluated" (dry-run does not consult the policy engine) — no secret content.
	"broker.dry_run_requested": {
		"provider", "command", "scopes_count", "policy_decision",
	},
	// broker token revocation action.
	// token_id: opaque token identifier used for audit correlation (not a credential value).
	// timestamp: UTC RFC3339 time of revocation.
	// provider_revocation_attempted / provider_revocation_succeeded: boolean metadata.
	"broker.token_revoked": {
		"provider", "actor_hmac", "token_id", "timestamp",
		"provider_revocation_attempted", "provider_revocation_succeeded",
	},
	// permissions: sorted "name=level" pairs joined by commas.
	// role_arn and session_policy_sha256 describe an AWS STS session; provider
	// and scope describe a Vault, GCP, Azure or OAuth mint (scope is the
	// granted path, scopes or resource, never a value).
	"mint": {
		"connection", "namespace", "repository", "permissions", "provider", "scope",
		"expires_at", "caller_kind", "reason", "role_arn", "session_policy_sha256",
	},
	// brokered-action events: names, decisions, counters and the digest of an
	// approved summary only.
	"run": {
		"connection", "runtime", "capability", "caller_kind", "decision", "exit", "duration_ms", "reason",
	},
	"call":    {"connection", "action", "caller_kind", "status", "reason", "machine", "serial"},
	"release": {"connection", "field", "unit", "caller_kind", "reason"},
	"connect": {"connection", "backend", "caller_kind", "reason"},
	"set":     {"connection", "field", "backend", "caller_kind", "reason"},
	// before and after summarise the rule, never a credential.
	"policy.change": {
		"change", "actor", "connection", "capability", "caller_kind", "before", "after", "digest", "reason",
	},
	"presence.decision": {"operation", "method", "result", "digest", "caller_kind", "reason"},
	"security.block":    {"command", "signals", "caller_kind"},
	"guard.block":       {"command", "rule", "caller_kind", "reason"},
	// configuration backup and restore: counts and the approved digest only.
	"config.backup":  {"destination_kind", "files", "caller_kind"},
	"config.restore": {"files", "change", "presence", "caller_kind"},
	// broker migration: counts and the digest of the old chain head, never a value.
	"broker.adopt":   {"count", "old_audit_head", "caller_kind"},
	"migrate.import": {"count", "request_digest", "caller_kind"},
	"broker.export":  {"count", "caller_kind"},

	// binding changes: host sets are authorities (no credential content).
	// attempted is the change an agent caller was refused.
	"binding.created":  {"connection", "caller_kind", "hosts_before", "hosts_after"},
	"binding.widened":  {"connection", "caller_kind", "hosts_before", "hosts_after"},
	"binding.narrowed": {"connection", "caller_kind", "hosts_before", "hosts_after"},
	"binding.refused":  {"connection", "caller_kind", "attempted", "hosts_before", "hosts_after"},

	// deploy-secret sync: names, targets, environments and outcomes. presence
	// is the digest of the request the human approved.
	"sync.write":           {"connection", "target", "environment", "name", "caller_kind", "presence", "outcome"},
	"sync.delete":          {"connection", "target", "environment", "name", "caller_kind", "presence", "outcome"},
	"sync.rotate.verify":   {"connection", "target", "environment", "name", "caller_kind", "presence", "outcome"},
	"sync.rotate.rollback": {"connection", "target", "environment", "name", "caller_kind", "presence", "outcome"},
	"sync.rotate.complete": {"connection", "target", "environment", "name", "caller_kind", "presence", "outcome", "retirement_scope"},
	"sync.rotate.queued":   {"connection", "target", "environment", "name", "caller_kind", "presence", "retirement_scope"},
	"sync.rotate.retire":   {"connection", "target", "environment", "name", "caller_kind", "presence", "retirement_scope"},
	// service units and machine credentials: names, scopes and expiry only.
	"service.enroll": {"connection", "unit", "scope", "allow_transient", "caller_kind", "presence", "outcome"},
	"service.revoke": {"connection", "unit", "caller_kind", "presence", "outcome"},
	"machine.issue":  {"name", "domain", "caps", "serial", "not_after", "caller_kind", "presence", "outcome"},
	"machine.revoke": {"name", "serial", "caller_kind", "presence", "outcome"},
}

// UIDKey is the extra key that names the account an event was recorded for. It
// is a numeric account id, so every action passes it through unchanged.
const UIDKey = "uid"

// Redact filters extra map keys against the SafeLogFields allowlist for action.
//
// Keys present in SafeLogFields[action], and UIDKey, are copied as-is.
// All other keys have their values replaced with HMAC(salt, fmt.Sprint(value)).
//
// If extra is nil, returns nil.
func Redact(salt []byte, action string, extra map[string]any) map[string]any {
	if extra == nil {
		return nil
	}
	allowed := map[string]bool{UIDKey: true}
	if keys, ok := safeLogFields[action]; ok {
		for _, k := range keys {
			allowed[k] = true
		}
	}

	out := make(map[string]any, len(extra))
	for k, v := range extra {
		if allowed[k] {
			out[k] = v
		} else {
			// Replace with HMAC of the value — never the value itself.
			out[k] = hmac.Of(salt, []byte(fmt.Sprint(v)))
		}
	}
	return out
}

// AllActions returns the list of all Action constants that must have SafeLogFields entries.
// Used by the init() completeness check and by tests.
func AllActions() []string {
	return []string{
		"write", "read", "delete", "list", "decrypt", "encrypt",
		"revoke", "rotate", "keyring_init", "kek_rotate", "term_destroy",
		"audit_rotate", "audit_verify", "audit_read",
		"policy_check", "token_issue", "token_revoke",
		"share", "unshare", "delegate",
		// placeholder listener deny action.
		"gateway_call",
		// Proxy lifecycle actions.
		"proxy.started", "proxy.stopped",
		// broker actions.
		"broker.exchange", "broker.cache_hit",
		"broker.direct_run_credential_access", "broker.direct_run_blocked",
		// child-env hygiene actions.
		"child_env.filter", "child_env.clean",
		// sandbox actions.
		"sandbox.launched", "sandbox.launch_refused", "sandbox.deny_applied",
		"key.operation", "key.policy_change",
		// canary actions.
		"canary.injected",
		// broker dry-run and token revocation actions.
		"broker.dry_run_requested", "broker.token_revoked",
		// placeholder proxy actions.
		"placeholder.misuse", "proxy.substituted", "egress.denied", "proxy.session",
		"egress.session", "egress.policy",
		"adapter.connection",
		"mint",
		"run", "call", "release", "connect", "set", "policy.change",
		"presence.decision", "security.block", "guard.block", "config.backup", "config.restore",
		"run.decided", "run.exited",
		"contained.leak_suspected", "sandbox.degraded", "canary.tripped",
		"approval.requested", "approval.granted", "approval.denied",
		"presence.decision", "policy.change",
		// binding change actions.
		"binding.created", "binding.widened", "binding.narrowed", "binding.refused",
		"broker.adopt", "broker.export", "migrate.import",
		"sync.write", "sync.delete", "sync.rotate.verify", "sync.rotate.rollback", "sync.rotate.complete",
		"service.enroll", "service.revoke", "machine.issue", "machine.revoke",
	}
}

func init() {
	// Compile-time completeness check: panic if any Action is missing from
	// the allowlist. This fires on package initialization.
	for _, action := range AllActions() {
		if _, ok := safeLogFields[action]; !ok {
			panic(fmt.Sprintf("audit/fields: Action %q is missing from SafeLogFields", action))
		}
	}
}
