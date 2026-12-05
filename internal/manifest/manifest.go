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
			// Managers — backend registry IDs; support follows the backend support policy.
			{ID: "bw", Category: CategoryManager, Status: Supported, Note: "Bitwarden CLI, including Vaultwarden servers"},
			{ID: "op", Category: CategoryManager, Status: Supported, Note: "1Password CLI"},
			{ID: "vault", Category: CategoryManager, Status: Supported, Note: "HashiCorp Vault KV v1 and v2, token or AppRole; live suite against a Vault dev server in CI; Vault SDK environment variables are ignored"},
			{ID: "aws-sm", Category: CategoryManager, Status: Supported, Note: "AWS Secrets Manager; static key pair, or the SDK chain only with ambient_credentials; live suite against moto in CI"},
			{ID: "sops", Category: CategoryManager, Status: Supported, Note: "SOPS files encrypted to age, read-only, decrypted in memory by the daemon; live suite against files written by the sops tool in CI"},
			{ID: "gcp-sm", Category: CategoryManager, Status: Community, Note: "Google Cloud Secret Manager; no live suite has passed yet (no emulator exists; the nightly job needs a test project); names allow letters, digits, '-' and '_' only", OptIn: true},
			{ID: "azure-kv", Category: CategoryManager, Status: Community, Note: "Azure Key Vault; no live suite has passed yet (the emulator cannot reproduce Entra authentication, so the nightly job needs a test vault); Set recovers a soft-deleted secret and names are validated", OptIn: true},
			{ID: "doppler", Category: CategoryManager, Status: Community, Note: "Doppler; cloud only, no live suite has passed yet (the nightly job needs a test config); Delete is checked only against a fake", OptIn: true},
			{ID: "infisical", Category: CategoryManager, Status: Community, Note: "Infisical; no live suite has passed yet (it needs a self-hosted server with Postgres and Redis, and no job runs one); Set updates an existing secret", OptIn: true},
			{ID: "op-connect", Category: CategoryManager, Status: Community, Note: "1Password Connect server; Set updates the existing item and an ambiguous title is an error, but no live suite has passed yet (the nightly job needs a Connect server); the op CLI stays the 1Password path", OptIn: true},
			{ID: "bws", Category: CategoryManager, Status: Community, Note: "Bitwarden Secrets Manager, read-only, machine-account token held by Keylatch; cloud only, no live suite has passed yet (the nightly job needs a test project)", OptIn: true},
			{ID: "keychain", Category: CategoryManager, Status: Preview, Note: "this computer's OS keychain (macOS Keychain, Secret Service, Windows Credential Manager); no sync or recovery; Windows values up to 2560 bytes; macOS needs a cgo build"},
			{ID: "file", Category: CategoryManager, Status: Preview, Note: "not recommended: keylatch holds the secrets"},

			// Runtimes — internal/runtime, internal/runner driver mode names.
			{ID: "gateway", Category: CategoryRuntime, Status: Supported, Note: "the child holds a gateway session token; typed gateway actions and, where a provider template declares them, SDK routes reached through the SDK base URL; certified provider contract"},
			{ID: "placeholder", Category: CategoryRuntime, Status: Supported, Note: "placeholder substitution toward the connection's own hosts, including HTTPS_PROXY for git and gh with minted installation tokens under gateway up --proxy-listen, and minted credentials for GitHub App, GCP, Azure and OAuth refresh connections (the command holds a placeholder; run sessions last as long as the run on a renewed lease) (redirects returned to the caller, authority and port pinned to the tunnel, resolved-address egress guard, echoed tokens masked); Supported on every platform: the escape suites prove on each that the child holds only placeholders and that nothing it sends directly carries the credential; only Linux also puts the child in a sandbox, so on macOS and Windows it can reach the network directly, holding no credential"},
			{ID: "contained", Category: CategoryRuntime, Status: Supported, Note: "the real value in the Keylatch sandbox: user, mount, PID and network namespaces, Landlock, seccomp, cgroup v2 and proxy-only egress on Linux, a Seatbelt profile on macOS, an AppContainer in a job object on Windows; Supported on all three, proven by the escape suites on each: closed exfiltration routes, egress only to bound hosts, filesystem and process isolation, runs ended with their processes; no terminal runs on macOS and Windows; under the system broker the sandbox is started as the calling user on all three, by a sandbox helper (root on Linux and macOS, a SYSTEM service on Windows), proven by the broker suite on each"},
			{ID: "adapter", Category: CategoryRuntime, Status: Supported, Note: "Postgres, MySQL (caching_sha2_password), and Redis/Valkey authenticate upstream over TLS; git and Docker credential helpers"},
			{ID: "minted", Category: CategoryRuntime, Status: Unavailable, Note: "not served on its own, and --runtime minted is refused: minted credentials are delivered through placeholder sessions, where keylatchd mints and renews the token and the command holds a placeholder (GitHub App, GCP, Azure and OAuth refresh); AWS and HashiCorp Vault are unavailable, because their requests are signed or used over non-HTTP protocols inside the command; issuance verified with stand-in servers, live-cloud proof outstanding"},

			// Platforms.
			{ID: "linux", Category: CategoryPlatform, Status: Supported, Note: "Linux broker plus isolated agent environment; contained runs through the broker as the calling user, by a sandbox helper that holds no key"},
			{ID: "macos", Category: CategoryPlatform, Status: Supported, Note: "LaunchDaemon broker, proven by the broker suite: install, adopt, presence-gated operations, launched-agent and service identification, service credentials; contained (Seatbelt, started as the calling user by a root sandbox helper) and placeholder runtimes proven by the escape suite and the broker suite; CI grants presence with a test-only build, so the authorization dialog itself is answered by a person, not by the suite"},
			{ID: "windows", Category: CategoryPlatform, Status: Supported, Note: "service broker, proven by the broker suite: install, adopt, launched-agent and service identification, service credentials; the credential path behind presence, from the SYSTEM prompt helper to the service's password check against the requester's account (another account's password is refused), proven with a CI-only presence answer, so the secure-desktop prompt itself is answered by a person, not by the suite; contained (AppContainer and job object, started with the calling user's token by a SYSTEM sandbox helper) and placeholder runtimes proven by the escape suite and the broker suite"},
			{ID: "tauri_desktop", Category: CategoryPlatform, Status: Unavailable, Note: "packaged desktop excluded"},

			// Cross-cutting features — explicit exclusions list.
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
