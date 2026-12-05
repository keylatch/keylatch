package doctor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/bw"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/crypto/kek"
	kexec "github.com/keylatch/keylatch/internal/exec"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// checkBackendEnvCredentials warns for every backend whose config accepts
// credentials from the environment instead of a stored credential_ref.
func checkBackendEnvCredentials(env llmcontext.Lookup) Check {
	return func(_ context.Context) Status {
		cfg, err := config.Load(paths.Config(env))
		if err != nil {
			cfg = config.Default()
		}
		var ids []string
		for id, b := range cfg.Backends {
			if b.AllowEnvCredentials && b.CredentialRef == "" {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		if len(ids) == 0 {
			return Status{
				Name: "backend.env_credentials", Section: "backends", OK: true,
				Detail: "no backend accepts credentials from the environment",
				Tags:   []string{"backend", "credentials"},
			}
		}
		return Status{
			Name: "backend.env_credentials", Section: "backends", OK: true, Warn: true,
			Detail: "backends reading credentials from environment variables: " + strings.Join(ids, ", "),
			Fix:    "Run 'keylatch setup vault <id>', set backends.<id>.credential_ref, and remove allow_env_credentials",
			Tags:   []string{"backend", "credentials"},
		}
	}
}

// checkBackendSelected checks that the configured backend is valid and
// supported on the current platform. The allowed set is derived from
// backend.KnownCanonicalNames() rather than a hardcoded literal, so
// registering a new backend (vault, aws-sm, gcp-sm, azure-kv, doppler,
// infisical, op-connect, ...) doesn't also require a doctor update to avoid
// a spurious hard FAIL for anyone using it.
func checkBackendSelected(env llmcontext.Lookup) Check {
	return func(_ context.Context) Status {
		cfgPath := paths.Config(env)
		cfg, err := config.Load(cfgPath)
		if err != nil || cfg.Backend == "" {
			return Status{
				Name:    "backend.selected",
				Section: "backends",
				OK:      true,
				Warn:    true,
				Detail:  "no backend configured",
				Fix:     "Run `keylatch setup` and pick one of: " + strings.Join(backend.SelectableManagers(), ", "),
				Tags:    []string{"backend"},
			}
		}
		canonical, ok := backend.CanonicalName(cfg.Backend)
		if !ok {
			return Status{
				Name:    "backend.selected",
				Section: "backends",
				OK:      false,
				Detail:  fmt.Sprintf("backend=%q is not a recognised value", cfg.Backend),
				Fix:     "Set backend to one of: " + strings.Join(backend.KnownCanonicalNames(), ", "),
				Tags:    []string{"backend"},
			}
		}
		if detail, supported, refused := refusedBackend(canonical); refused {
			return Status{
				Name:    "backend.selected",
				Section: "backends",
				OK:      false,
				Detail:  detail,
				Fix:     "Run `keylatch setup` and pick one of: " + strings.Join(supported, ", "),
				Tags:    []string{"backend"},
			}
		}
		return Status{
			Name:    "backend.selected",
			Section: "backends",
			OK:      true,
			Detail:  fmt.Sprintf("backend=%s platform_supported=true", canonical),
			Tags:    []string{"backend"},
		}
	}
}

// checkBackendOP checks whether the `op` CLI is available. It only warns
// about authentication when op is the SELECTED backend — a merely-
// installed op CLI on a machine configured to use a different backend is
// informational, not something requiring action. session=unknown/signed_in=
// unknown literals were removed rather than fabricated: real auth-state
// probing (without exposing the token) is checkBackendOPAuth's job.
func checkBackendOP(env llmcontext.Lookup, probe kexec.Probe) Check {
	return func(ctx context.Context) Status {
		bin := "op"
		if override := env("KEYLATCH_OP_BIN"); override != "" {
			bin = override
		}
		p, ok, err := probe.Find(ctx, bin)
		if err != nil {
			return Status{
				Name:    "backend.op",
				Section: "backends",
				OK:      false,
				Detail:  fmt.Sprintf("error probing op: %v", err),
				Tags:    []string{"backend", "op"},
			}
		}
		if !ok {
			return Status{
				Name:    "backend.op",
				Section: "backends",
				OK:      true,
				Detail:  fmt.Sprintf("op binary not found (bin=%q); 1Password backend unavailable", bin),
				Tags:    []string{"backend", "op"},
			}
		}
		ver, _ := probe.Version(ctx, p)

		cfgPath := paths.Config(env)
		cfg, cfgErr := config.Load(cfgPath)
		if cfgErr != nil {
			cfg = config.Default()
		}
		if cfg.Backend != "op" {
			return Status{
				Name:    "backend.op",
				Section: "backends",
				OK:      true,
				Detail:  fmt.Sprintf("op_bin=%s version=%s (backend not selected)", p, ver),
				Tags:    []string{"backend", "op"},
			}
		}
		return Status{
			Name:    "backend.op",
			Section: "backends",
			OK:      true,
			Warn:    true,
			Detail:  fmt.Sprintf("op_bin=%s version=%s", p, ver),
			Fix:     "Run `op signin` to authenticate with 1Password.",
			Tags:    []string{"backend", "op"},
		}
	}
}

// checkBackendBW checks whether the `bw` CLI is available. See checkBackendOP
// for the rationale: only warns when bw is the SELECTED backend, and
// drops the fabricated session=unknown literal.
func checkBackendBW(env llmcontext.Lookup, probe kexec.Probe) Check {
	return func(ctx context.Context) Status {
		p, ok, err := probe.Find(ctx, "bw")
		if err != nil {
			return Status{
				Name:    "backend.bw",
				Section: "backends",
				OK:      false,
				Detail:  fmt.Sprintf("error probing bw: %v", err),
				Tags:    []string{"backend", "bw"},
			}
		}
		if !ok {
			return Status{
				Name:    "backend.bw",
				Section: "backends",
				OK:      true,
				Detail:  "bw binary not found; Bitwarden backend unavailable",
				Tags:    []string{"backend", "bw"},
			}
		}
		ver, _ := probe.Version(ctx, p)

		cfgPath := paths.Config(env)
		cfg, cfgErr := config.Load(cfgPath)
		if cfgErr != nil {
			cfg = config.Default()
		}
		if cfg.Backend != "bw" {
			return Status{
				Name:    "backend.bw",
				Section: "backends",
				OK:      true,
				Detail:  fmt.Sprintf("bw_bin=%s version=%s (backend not selected)", p, ver),
				Tags:    []string{"backend", "bw"},
			}
		}
		return Status{
			Name:    "backend.bw",
			Section: "backends",
			OK:      true,
			Warn:    true,
			Detail:  fmt.Sprintf("bw_bin=%s version=%s", p, ver),
			Fix:     "Run `bw login` and export BW_SESSION to use Bitwarden backend.",
			Tags:    []string{"backend", "bw"},
		}
	}
}

// checkBackendOPAuth checks 1Password authentication without exposing the token.
// It verifies OP_SERVICE_ACCOUNT_TOKEN is set (not empty) and runs
// `op whoami --format=json` to confirm the token actually authenticates —
// token value never in output, only its exit-code-derived verdict.
func checkBackendOPAuth(env llmcontext.Lookup, probe kexec.Probe, runner kexec.CommandRunner) Check {
	return func(ctx context.Context) Status {
		// Only run when op backend is selected.
		cfgPath := paths.Config(env)
		cfg, err := config.Load(cfgPath)
		if err != nil {
			cfg = config.Default()
		}
		if cfg.Backend != "op" {
			return Status{
				Name:    "backend.op.auth",
				Section: "backends",
				OK:      true,
				Detail:  "op auth check skipped (backend != op)",
				Tags:    []string{"backend", "op", "auth"},
			}
		}

		// check presence only — never expose the token value.
		tokenSet := env("OP_SERVICE_ACCOUNT_TOKEN") != ""
		if !tokenSet {
			// A token sealed for the gateway unit is not in this shell's
			// environment on purpose; point at the check that can read it.
			if sealed, _ := filepath.Glob(filepath.Join(paths.GatewayDir(env), "*.cred")); slices.ContainsFunc(sealed, func(p string) bool { return filepath.Base(p) != "kek.cred" }) {
				return Status{
					Name:    "backend.op.auth",
					Section: "backends",
					OK:      true,
					Detail:  "no OP_SERVICE_ACCOUNT_TOKEN in this shell; a backend credential is sealed for the gateway unit",
					Fix:     "Run `keylatch gateway status --check-backend` to verify the sealed credential, with `op whoami` for 1Password (the value is not printed).",
					Tags:    []string{"backend", "op", "auth"},
				}
			}
			// Biometric may be available; treat as warn not error.
			return Status{
				Name:    "backend.op.auth",
				Section: "backends",
				OK:      true,
				Warn:    true,
				Detail:  "OP_SERVICE_ACCOUNT_TOKEN not set; biometric or manual signin required",
				Fix:     "Set OP_SERVICE_ACCOUNT_TOKEN for non-interactive use, or run `op signin`.",
				Tags:    []string{"backend", "op", "auth"},
			}
		}

		// Resolve the op binary so we can actually verify the token works,
		// rather than just trusting that it is non-empty.
		bin := env("KEYLATCH_OP_BIN")
		if bin == "" {
			var ok bool
			bin, ok, _ = probe.Find(ctx, "op")
			if !ok {
				return Status{
					Name:    "backend.op.auth",
					Section: "backends",
					OK:      true,
					Warn:    true,
					Detail:  "op binary not found; cannot verify auth",
					Tags:    []string{"backend", "op", "auth"},
				}
			}
		}

		// Run `op whoami --format=json` to confirm the token actually
		// authenticates. A revoked/expired OP_SERVICE_ACCOUNT_TOKEN must not
		// report OK here — that was the entire point of this check's name.
		_, _, exitCode, runErr := runner.Run(ctx, bin, []string{"whoami", "--format=json"}, nil)
		if runErr != nil || exitCode != 0 {
			return Status{
				Name:    "backend.op.auth",
				Section: "backends",
				OK:      false,
				Detail:  "OP_SERVICE_ACCOUNT_TOKEN is set but `op whoami` failed — token may be revoked or expired",
				Fix:     "Generate a fresh service account token, or run `op signin` for an interactive session.",
				Tags:    []string{"backend", "op", "auth"},
			}
		}

		return Status{
			Name:    "backend.op.auth",
			Section: "backends",
			OK:      true,
			Detail:  "OP_SERVICE_ACCOUNT_TOKEN is set and verified via `op whoami` (value redacted)",
			Tags:    []string{"backend", "op", "auth"},
		}
	}
}

// checkBackendBWSession checks Bitwarden session state without exposing BW_SESSION.
// BW_SESSION value is never printed.
func checkBackendBWSession(env llmcontext.Lookup, probe kexec.Probe) Check {
	return func(ctx context.Context) Status {
		// Only run when bw backend is selected.
		cfgPath := paths.Config(env)
		cfg, err := config.Load(cfgPath)
		if err != nil {
			cfg = config.Default()
		}
		if cfg.Backend != "bw" {
			return Status{
				Name:    "backend.bw.session",
				Section: "backends",
				OK:      true,
				Detail:  "bw session check skipped (backend != bw)",
				Tags:    []string{"backend", "bw", "session"},
			}
		}

		// check presence only — never expose BW_SESSION value.
		sessionSet := env("BW_SESSION") != ""

		// A cached session (from `keylatch setup vault bitwarden`) is an equally
		// valid source of BW_SESSION — checkBackendBWSession must not warn
		// just because the ambient env var itself is unset. StatSession
		// reads only the sidecar metadata file, never the token.
		cacheStatus, cacheErr := bw.StatSession(env)
		cachedValid := cacheErr == nil && cacheStatus.Present && !cacheStatus.Expired

		if !sessionSet && !cachedValid {
			detail := "BW_SESSION not set and no cached session; vault may be locked"
			if cacheErr == nil && cacheStatus.Present && cacheStatus.Expired {
				detail = fmt.Sprintf("cached session expired at %s; vault may be locked",
					cacheStatus.ExpiresAt.Format(time.RFC3339))
			}
			return Status{
				Name:    "backend.bw.session",
				Section: "backends",
				OK:      true,
				Warn:    true,
				Detail:  detail,
				Fix:     "Run `keylatch setup vault bitwarden` (or export BW_SESSION yourself — see README §Non-interactive use).",
				Tags:    []string{"backend", "bw", "session"},
			}
		}

		// bw binary available?
		bin, ok, _ := probe.Find(ctx, "bw")
		if !ok {
			return Status{
				Name:    "backend.bw.session",
				Section: "backends",
				OK:      true,
				Warn:    true,
				Detail:  "bw binary not found; cannot verify vault lock state",
				Tags:    []string{"backend", "bw", "session"},
			}
		}

		// do not print BW_SESSION or the cached token; just report binary
		// path and session presence/source.
		_ = bin
		detail := "BW_SESSION is set (value redacted); vault lock state unknown without bw status call"
		if !sessionSet && cachedValid {
			detail = fmt.Sprintf("cached session present (value redacted), expires_at=%s",
				cacheStatus.ExpiresAt.Format(time.RFC3339))
		}
		return Status{
			Name:    "backend.bw.session",
			Section: "backends",
			OK:      true,
			Detail:  detail,
			Tags:    []string{"backend", "bw", "session"},
		}
	}
}

// checkBackendFile checks that the vault directory is writable.
func checkBackendFile(env llmcontext.Lookup) Check {
	return func(_ context.Context) Status {
		vaultDir := paths.Vault(env)
		info, err := os.Stat(vaultDir)
		if err != nil {
			if os.IsNotExist(err) {
				return Status{
					Name:    "backend.file",
					Section: "backends",
					OK:      false,
					Detail:  fmt.Sprintf("vault_dir=%s not found", vaultDir),
					Fix:     "Run `keylatch setup` to create the vault directory.",
					Tags:    []string{"backend", "file"},
				}
			}
			return Status{
				Name:    "backend.file",
				Section: "backends",
				OK:      false,
				Detail:  fmt.Sprintf("vault_dir=%s error: %v", vaultDir, err),
				Tags:    []string{"backend", "file"},
			}
		}
		if !info.IsDir() {
			return Status{
				Name:    "backend.file",
				Section: "backends",
				OK:      false,
				Detail:  fmt.Sprintf("vault_dir=%s is not a directory", vaultDir),
				Tags:    []string{"backend", "file"},
			}
		}
		st := Status{
			Name:    "backend.file",
			Section: "backends",
			OK:      true,
			Detail:  fmt.Sprintf("vault_dir=%s exists mode=%04o", vaultDir, info.Mode().Perm()),
			Tags:    []string{"backend", "file"},
		}
		if selectedBackend(env) == "file" {
			st.Warn = true
			st.Detail += "; not recommended: keylatch holds the secrets"
			st.Fix = "Keylatch keeps the secrets in its own encrypted files, under a key held in the same OS keyring or a passphrase. See " + fileBackendDoc + " for what that does and does not protect, and how to move to a password manager or the OS keychain."
		}
		return st
	}
}

// checkPlaintextKEK reports a file-backend vault identity stored in plaintext
// next to the vault, from which any same-user process can derive the KEK.
func checkPlaintextKEK(env llmcontext.Lookup) Check {
	return func(_ context.Context) Status {
		st := Status{Name: "backend.kek", Section: "backends", OK: true, Tags: []string{"backend", "file", "kek"}}
		if cfg, err := config.Load(paths.Config(env)); err == nil {
			if canonical, ok := backend.CanonicalName(cfg.Backend); ok && canonical != "file" {
				st.Detail = fmt.Sprintf("not applicable: backend=%s", canonical)
				return st
			}
		}
		if p := env("KEYLATCH_AGE_IDENTITY"); p != "" {
			st.Warn = true
			st.Detail = fmt.Sprintf("plaintext KEK on disk: operator-supplied identity file %s (KEYLATCH_AGE_IDENTITY)", p)
			st.Fix = "Keep that file off this machine's disk (hardware token or tmpfs), or unset KEYLATCH_AGE_IDENTITY and use an OS keyring."
			return st
		}

		vi := kek.VaultIdentity{Path: paths.KeyringIdentityPath(env)}
		loc, onDisk, err := vi.Location()
		if err != nil {
			st.OK = false
			st.Detail = fmt.Sprintf("cannot inspect vault identity: %v", err)
			return st
		}
		const migrateFix = "Run `keylatch setup` in a session with an unlocked OS keyring (macOS Keychain or a Secret Service such as GNOME Keyring/KWallet) to move the key there and delete the file."
		switch {
		case loc == kek.IdentityInKeyring && onDisk:
			st.OK = false
			st.Detail = fmt.Sprintf("plaintext KEK on disk: %s remains although the KEK is in the OS keyring", vi.Path)
			st.Fix = migrateFix
		case loc == kek.IdentityInKeyring:
			st.Detail = "KEK held in the OS keyring"
		case loc == kek.IdentityInFileAcknowledged:
			st.OK = false
			st.Detail = fmt.Sprintf("plaintext KEK on disk: %s (allowed by allow_insecure_file_kek in the operator config); any process running as this user can decrypt the vault offline", vi.Path)
			st.Fix = migrateFix + " Then remove allow_insecure_file_kek from the config file."
		case loc == kek.IdentityInFileUnacknowledged:
			st.OK = false
			st.Detail = fmt.Sprintf("plaintext KEK on disk: %s; any process running as this user can decrypt the vault offline", vi.Path)
			st.Fix = migrateFix + " Without a keyring, run `keylatch setup` in a terminal to protect the key with a passphrase."
		default:
			st.Detail = "no vault identity found"
		}
		return st
	}
}
