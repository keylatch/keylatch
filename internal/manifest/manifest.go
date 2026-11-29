// Package manifest is the single source of truth for what this Keylatch
// build supports. CLI help/doctor, the web UI, packaging and tests consume
// this manifest rather than hardcoding their own copy of the scope table.
package manifest

import "fmt"

// Status is the support level for one manifest entry.
type Status string

const (
	// Supported: enabled in this build. Fully wired, enforced and covered by
	// a live compliance suite.
	Supported Status = "supported"
	// Preview: enabled, but not yet certified on this platform or path.
	Preview Status = "preview"
	// Community: builds and passes fake-based unit tests only. Listed but
	// never enabled by this manifest; use needs the explicit opt-in, and only
	// where the entry is marked OptIn.
	Community Status = "community"
	// Deprecated marks an entry kept for migration only and removed in a later
	// release. This manifest never enables it.
	Deprecated Status = "deprecated"
	// Unavailable: gated out of this build. Unreachable via CLI/API/MCP/UI
	// entry points, regardless of feature flags or environment overrides,
	// except a manager entry marked OptIn.
	Unavailable Status = "unavailable"
	// Experimental: exists in source but is neither certified nor gated as a
	// release boundary. Never enabled — see Enabled.
	Experimental Status = "experimental"
)

// Category groups related entries.
type Category string

const (
	CategoryManager  Category = "manager"  // password/secret managers and backends
	CategoryRuntime  Category = "runtime"  // agent execution/transport modes
	CategoryFeature  Category = "feature"  // cross-cutting product features
	CategoryPlatform Category = "platform" // deployment OS/packaging targets
)

// Entry describes one manifest-tracked capability.
type Entry struct {
	// ID is a stable, lowercase, machine-readable identifier. For managers
	// and runtimes this matches the identifier used elsewhere in the
	// codebase (e.g. backend registry IDs, runtime mode names) where one
	// exists.
	ID       string
	Category Category
	Status   Status
	// Note explains the disposition in one line — why it's supported,
	// gated, or experimental, and what (if anything) unlocks it later.
	Note string
	// OptIn marks a manager backend that is not enabled but may be opened by
	// naming it in KEYLATCH_ALLOW_UNSUPPORTED_BACKEND. Without it an entry
	// that is not enabled is unreachable, whatever the environment says.
	OptIn bool
}

// Manifest is an ordered, immutable set of entries for one build.
type Manifest struct {
	Entries []Entry
}

// Current returns the support manifest of this build.
func Current() Manifest {
	return Manifest{
		Entries: []Entry{
			// Managers — backend registry IDs; tiers follow the backend support policy.
			{ID: "bw", Category: CategoryManager, Status: Supported, Note: "Bitwarden CLI, including Vaultwarden servers"},
			{ID: "op", Category: CategoryManager, Status: Supported, Note: "1Password CLI"},
			{ID: "file", Category: CategoryManager, Status: Unavailable, Note: "Keylatch own encrypted store, not a password manager: a test fixture and an opt-in for existing installs; recovery, integrity and migration are unproven", OptIn: true},
			{ID: "vault", Category: CategoryManager, Status: Supported, Note: "HashiCorp Vault KV v1 and v2, token or AppRole; live suite against a Vault dev server in CI; Vault SDK environment variables are ignored"},
			{ID: "aws-sm", Category: CategoryManager, Status: Supported, Note: "AWS Secrets Manager; static key pair, or the SDK chain only with ambient_credentials; live suite against moto in CI"},
			{ID: "sops", Category: CategoryManager, Status: Supported, Note: "SOPS files encrypted to age, read-only, decrypted in memory by the daemon; live suite against files written by the sops tool in CI"},
			{ID: "gcp-sm", Category: CategoryManager, Status: Community, Note: "Google Cloud Secret Manager; no live suite has passed yet (no emulator exists; the nightly job needs a test project); names allow letters, digits, '-' and '_' only", OptIn: true},
			{ID: "azure-kv", Category: CategoryManager, Status: Community, Note: "Azure Key Vault; no live suite has passed yet (the emulator cannot reproduce Entra authentication, so the nightly job needs a test vault); Set recovers a soft-deleted secret and names are validated", OptIn: true},
			{ID: "doppler", Category: CategoryManager, Status: Community, Note: "Doppler; cloud only, no live suite has passed yet (the nightly job needs a test config); Delete is checked only against a fake", OptIn: true},
			{ID: "infisical", Category: CategoryManager, Status: Community, Note: "Infisical; no live suite has passed yet (it needs a self-hosted server with Postgres and Redis, and no job runs one); Set updates an existing secret", OptIn: true},
			{ID: "op-connect", Category: CategoryManager, Status: Community, Note: "1Password Connect server; Set updates the existing item and an ambiguous title is an error, but no live suite has passed yet (the nightly job needs a Connect server); the op CLI stays the 1Password path", OptIn: true},
			{ID: "bws", Category: CategoryManager, Status: Community, Note: "Bitwarden Secrets Manager, read-only, machine-account token held by Keylatch; cloud only, no live suite has passed yet (the nightly job needs a test project)", OptIn: true},
			{ID: "keychain", Category: CategoryManager, Status: Deprecated, Note: "macOS Keychain secrets; the Keychain stays as a key store, not as a backend"},
			{ID: "keeper", Category: CategoryManager, Status: Deprecated, Note: "vendor CLI sessions are directly callable by an agent, so it cannot be brokered"},
			{ID: "lastpass", Category: CategoryManager, Status: Deprecated, Note: "vendor CLI sessions are directly callable by an agent, so it cannot be brokered", OptIn: true},
			{ID: "proton-pass", Category: CategoryManager, Status: Deprecated, Note: "vendor CLI sessions are directly callable by an agent, so it cannot be brokered"},

			// Runtimes — internal/runtime, internal/runner driver mode names.
			{ID: "gateway_typed", Category: CategoryRuntime, Status: Supported, Note: "typed gateway actions; certified provider contract"},
			{ID: "gateway_sdk", Category: CategoryRuntime, Status: Supported, Note: "certified provider SDK routes only"},
			{ID: "placeholder", Category: CategoryRuntime, Status: Supported, Note: "tier D3 placeholder substitution; Supported on Linux, proven by the containment tests; runs on macOS and Windows but no escape suite proves it there"},
			{ID: "contained", Category: CategoryRuntime, Status: Supported, Note: "tier D5 raw value in the Keylatch sandbox: user, mount, PID and network namespaces, Landlock, seccomp, cgroup v2 and proxy-only egress; Supported on Linux, proven by the containment tests; the macOS (Seatbelt) and Windows (AppContainer) sandboxes run but no escape suite proves them"},
			{ID: "adapter", Category: CategoryRuntime, Status: Supported, Note: "tier D4 Postgres, MySQL (caching_sha2_password), and Redis/Valkey authenticate upstream over TLS; npm, PyPI and Cargo use host-bound D3 registry slots"},
			{ID: "gateway_proxy", Category: CategoryRuntime, Status: Unavailable, Note: "generic HTTPS_PROXY injection is served by tier D3 placeholder substitution; the GitHub App proxy runs under gateway up --proxy-listen"},
			{ID: "minted", Category: CategoryRuntime, Status: Supported, Note: "scoped credentials for one command: GitHub App tokens and Vault leases are revoked on exit; AWS STS, GCP, Azure and OAuth tokens expire at their policy-bounded lifetime; GCP/Azure SDK metadata endpoints are session-bound and audited; provider issuance verified with stub servers, live-cloud proof outstanding"},

			// Platforms.
			{ID: "linux", Category: CategoryPlatform, Status: Supported, Note: "Linux broker plus isolated agent environment"},
			{ID: "macos", Category: CategoryPlatform, Status: Preview, Note: "broker daemon available; contained and placeholder tiers unproven on this OS"},
			{ID: "windows", Category: CategoryPlatform, Status: Preview, Note: "broker daemon available; contained and placeholder tiers unproven on this OS"},
			{ID: "tauri_desktop", Category: CategoryPlatform, Status: Unavailable, Note: "packaged desktop excluded"},

			// Cross-cutting features — explicit exclusions list.
			{ID: "github_app_proxy", Category: CategoryFeature, Status: Supported, Note: "HTTPS_PROXY for git and gh under gateway up --proxy-listen: minted installation tokens, redirects returned to the caller, authority and port pinned to the tunnel, resolved-address egress guard, echoed tokens masked; Linux, macOS and Windows"},
			{ID: "mcp_proxy", Category: CategoryFeature, Status: Preview, Note: "bound bearer and OAuth injection for remote MCP servers; local protocol tests, live harness verification pending"},
			{ID: "mcp_explain", Category: CategoryFeature, Status: Supported, Note: "policy-only run explanation for MCP callers, always evaluated as an agent"},
			{ID: "agent_sandbox_install", Category: CategoryFeature, Status: Preview, Note: "explicit Claude Code sandbox settings merge; runtime isolation and socket reachability need host verification"},
			{ID: "admin", Category: CategoryFeature, Status: Unavailable, Note: "team/admin console excluded"},
			{ID: "team", Category: CategoryFeature, Status: Unavailable, Note: "team policy and delegated identities are not shipped yet"},
			{ID: "sso", Category: CategoryFeature, Status: Unavailable, Note: "OIDC/SSO excluded"},
			{ID: "hardware_attestation", Category: CategoryFeature, Status: Unavailable, Note: "hardware attestation/approval claims excluded"},
			{ID: "approval_inbox", Category: CategoryFeature, Status: Unavailable, Note: "approval inbox/actions/streams excluded; approval-required operations deny honestly"},
			{ID: "hosted_telemetry", Category: CategoryFeature, Status: Unavailable, Note: "hosted telemetry excluded"},
			{ID: "receipt_sharing", Category: CategoryFeature, Status: Unavailable, Note: "hosted receipt sharing excluded"},
			{ID: "community_loading", Category: CategoryFeature, Status: Unavailable, Note: "community template installation/loading excluded"},
			{ID: "manager_mutation", Category: CategoryFeature, Status: Unavailable, Note: "reconnect changes a local reference only; create/update/delete/rotate on the manager itself is excluded"},
		},
	}
}

// Lookup returns the entry with the given ID, if present.
func (m Manifest) Lookup(id string) (Entry, bool) {
	for _, e := range m.Entries {
		if e.ID == id {
			return e, true
		}
	}
	return Entry{}, false
}

// Status returns the status of id, or Unavailable if id is not tracked by
// the manifest. Default-deny: an untracked ID is never treated as usable.
func (m Manifest) Status(id string) Status {
	if e, ok := m.Lookup(id); ok {
		return e.Status
	}
	return Unavailable
}

// Enabled reports whether id may be used by this build. Only Supported and
// Preview entries are enabled — Community, Deprecated and Experimental entries
// are excluded, so no environment variable, feature flag, or config override
// can turn on an uncertified credential path. The one exception is a manager
// entry marked OptIn, which backend.CheckSupported opens for an operator who
// names it explicitly. This is the enforcement point consumers should call
// before allowing an operation to proceed.
func (m Manifest) Enabled(id string) bool {
	s := m.Status(id)
	return s == Supported || s == Preview
}

// OptInAllowed reports whether id is a manager entry an operator may open
// explicitly although it is not enabled.
func (m Manifest) OptInAllowed(id string) bool {
	e, ok := m.Lookup(id)
	return ok && e.Category == CategoryManager && e.OptIn && !m.Enabled(id)
}

// ByCategory returns entries in category, preserving manifest order.
func (m Manifest) ByCategory(category Category) []Entry {
	var out []Entry
	for _, e := range m.Entries {
		if e.Category == category {
			out = append(out, e)
		}
	}
	return out
}

// String renders an entry as "id: status (note)" for CLI/log output.
func (e Entry) String() string {
	return fmt.Sprintf("%s: %s (%s)", e.ID, e.Status, e.Note)
}
