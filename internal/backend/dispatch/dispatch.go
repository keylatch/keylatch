// Package dispatch selects and caches the configured backend for the lifetime
// of one keylatch process. Resolution order (first non-empty wins):
//  1. cfg.Backend (from ~/.keylatch/config.json)
//  2. KEYLATCH_BACKEND env var
//
// There is no default: with neither set, selection fails and names the
// supported managers. A backend the support manifest does not enable opens
// only through the opt-in checked by backend.CheckSupported.
//
// Backends are registered via init() side-effects (import the
// internal/backend/all package to pull in all built-in backends).
package dispatch

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/childstore"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// ErrNoBackend is returned when neither the config nor the environment names a backend.
var ErrNoBackend = errors.New("no backend configured")

// ErrUnknownBackend is returned when the requested backend name is not
// registered in backend.Default. Known lists the registered backend names at
// the time of the error.
type ErrUnknownBackend struct {
	Name  string
	Known []string
}

func (e ErrUnknownBackend) Error() string {
	if len(e.Known) == 0 {
		return fmt.Sprintf("unknown backend %q; no backends registered (import internal/backend/all)", e.Name)
	}
	return fmt.Sprintf("unknown backend %q; valid values: %s", e.Name, strings.Join(e.Known, ", "))
}

// nolint:gochecknoglobals
var (
	mu       sync.Mutex
	once     sync.Once
	instance backend.Backend
	initErr  error
)

// Select returns the configured Backend, instantiated once per process.
// Thread-safe; uses sync.Once for caching.
func Select(ctx context.Context, cfg config.Config, env llmcontext.Lookup) (backend.Backend, error) {
	once.Do(func() {
		instance, initErr = selectBackend(ctx, cfg, env)
	})
	return instance, initErr
}

// ClearCached clears the cached backend instance so the next call to Select
// will re-resolve the backend. Used by production commands that switch the
// active backend (e.g. keylatch keychain, keylatch op, keylatch bw).
//
// NOT goroutine-safe against concurrent Select() calls. Callers must ensure
// no Select() is in flight before calling ClearCached.
func ClearCached() {
	mu.Lock()
	defer mu.Unlock()
	once = sync.Once{} // not goroutine-safe against concurrent Select()
	instance = nil
	initErr = nil
}

// Open creates an uncached backend. The caller must close it after use.
// Long-running services use this to recover after configuration or unlock changes.
func Open(ctx context.Context, cfg config.Config, env llmcontext.Lookup) (backend.Backend, error) {
	return selectBackend(ctx, cfg, env)
}

// selectBackend performs the actual backend resolution (called once via Once).
func selectBackend(ctx context.Context, cfg config.Config, env llmcontext.Lookup) (backend.Backend, error) {
	// A verb the system broker runs for a user reads that user's partition
	// through the descriptor the broker passed.
	if env != nil {
		if st, ok, err := childstore.FromEnv(env); ok {
			if err != nil {
				return nil, err
			}
			return st, nil
		}
	}
	// Resolution order: cfg.Backend → env("KEYLATCH_BACKEND"); no default.
	name := cfg.Backend
	if name == "" && env != nil {
		name = env("KEYLATCH_BACKEND")
	}
	if name == "" {
		return nil, fmt.Errorf("%w: run 'keylatch setup' and pick a manager (supported: %s)",
			ErrNoBackend, strings.Join(backend.SupportedManagers(), ", "))
	}
	canonicalName, ok := backend.CanonicalName(name)
	if !ok {
		return nil, ErrUnknownBackend{Name: name, Known: backend.KnownCanonicalNames()}
	}
	name = canonicalName
	if err := backend.CheckSupported(name); err != nil {
		return nil, err
	}

	// Build Settings from config fields so factory functions can decode them.
	// Credentials come from the stored credential_ref, never from the
	// environment unless the config opts in.
	settings, err := resolveSettings(name, cfg, env)
	if err != nil {
		return nil, err
	}

	factory, ok := backend.Default.Get(name)
	if !ok {
		return nil, ErrUnknownBackend{Name: name, Known: backend.Default.List()}
	}

	return factory(ctx, backend.BackendConfig{Name: name, Settings: settings})
}

// buildSettings constructs the Settings map for the given backend name from
// the config and environment. Factories decode this map into typed structs.
func buildSettings(name string, cfg config.Config, env llmcontext.Lookup) map[string]interface{} {
	s := make(map[string]interface{})

	switch name {
	case "file":
		dir := cfg.DataDir
		if dir == "" && env != nil {
			dir = env("KEYLATCH_VAULT_PATH")
		}
		if dir == "" && env != nil {
			dir = env("KEYLATCH_DATA_DIR")
		}
		if dir == "" && env != nil {
			dir = paths.Vault(env)
		}
		if dir == "" && env == nil {
			dir = paths.Vault(llmcontext.DefaultLookup)
		}
		s["data_dir"] = dir

		// Allow KEYLATCH_KEYRING_PATH env var to override the keyring location.
		// The factory falls back to paths.KeyringPath(DefaultLookup) when this is empty.
		if env != nil {
			if krPath := env("KEYLATCH_KEYRING_PATH"); krPath != "" {
				s["keyring_path"] = krPath
			}
		}

	case "keychain":
		// keychain options are resolved from defaults inside the factory.
		// Pass runner/env references via dedicated keys.
		s["env"] = env

	case "op":
		s["env"] = env
		if cfg.OP != nil {
			s["vault"] = cfg.OP.Vault
			s["bin"] = cfg.OP.Bin
		}
		if env != nil {
			setIfEnv(s, "vault", env, "KEYLATCH_OP_VAULT")
			setIfEnv(s, "bin", env, "KEYLATCH_OP_BIN")
		}

	case "bw":
		s["env"] = env
		if cfg.BW != nil {
			s["server"] = cfg.BW.Server
			s["folder"] = cfg.BW.Folder
			s["collection"] = cfg.BW.Collection
			s["organization_id"] = cfg.BW.OrganizationID
			s["namespaces"] = cfg.BW.Namespaces
			s["bin"] = cfg.BW.Bin
		}
		if env != nil {
			setIfEnv(s, "server", env, "KEYLATCH_BW_SERVER")
			setIfEnv(s, "folder", env, "KEYLATCH_BW_FOLDER")
			setIfEnv(s, "collection", env, "KEYLATCH_BW_COLLECTION")
			setIfEnv(s, "bin", env, "KEYLATCH_BW_BIN")
		}

	case "proton-pass":
		s["env"] = env
		if env != nil {
			setIfEnv(s, "vault", env, "KEYLATCH_PROTON_PASS_VAULT")
			setIfEnv(s, "bin", env, "KEYLATCH_PROTON_PASS_BIN")
			setIfEnv(s, "item_prefix", env, "KEYLATCH_PROTON_PASS_ITEM_PREFIX")
		}

	case "keeper":
		if env != nil {
			setIfEnv(s, "bin", env, "KEYLATCH_KEEPER_BIN")
			setIfEnv(s, "account_uid", env, "KEYLATCH_KEEPER_ACCOUNT_UID")
		}

	case "lastpass":
		if env != nil {
			setIfEnv(s, "bin", env, "KEYLATCH_LASTPASS_BIN")
			setIfEnv(s, "username", env, "KEYLATCH_LASTPASS_USERNAME")
		}

	case "vault":
		if env != nil {
			setIfEnv(s, "address", env, "KEYLATCH_VAULT_ADDR", "VAULT_ADDR")
			setIfEnv(s, "mount", env, "KEYLATCH_VAULT_MOUNT")
			setIfEnv(s, "kv_version", env, "KEYLATCH_VAULT_KV_VERSION")
			setIfEnv(s, "namespace", env, "KEYLATCH_VAULT_NAMESPACE", "VAULT_NAMESPACE")
		}

	case "aws-sm":
		if env != nil {
			setIfEnv(s, "region", env, "KEYLATCH_AWS_SM_REGION", "AWS_REGION", "AWS_DEFAULT_REGION")
			setIfEnv(s, "force_delete", env, "KEYLATCH_AWS_SM_FORCE_DELETE")
			setIfEnv(s, "endpoint", env, "KEYLATCH_AWS_SM_ENDPOINT")
		}

	case "gcp-sm":
		if env != nil {
			setIfEnv(s, "project_id", env, "KEYLATCH_GCP_PROJECT_ID", "GOOGLE_CLOUD_PROJECT", "GCLOUD_PROJECT")
		}

	case "azure-kv":
		if env != nil {
			setIfEnv(s, "vault_url", env, "KEYLATCH_AZURE_KV_URL", "KEYLATCH_AZURE_VAULT_URL")
			setIfEnv(s, "tenant_id", env, "KEYLATCH_AZURE_TENANT_ID", "AZURE_TENANT_ID")
			setIfEnv(s, "client_id", env, "KEYLATCH_AZURE_CLIENT_ID", "AZURE_CLIENT_ID")
		}

	case "doppler":
		if env != nil {
			setIfEnv(s, "project", env, "KEYLATCH_DOPPLER_PROJECT", "DOPPLER_PROJECT")
			setIfEnv(s, "config", env, "KEYLATCH_DOPPLER_CONFIG", "DOPPLER_CONFIG")
			setIfEnv(s, "base_url", env, "KEYLATCH_DOPPLER_BASE_URL")
		}

	case "infisical":
		if env != nil {
			setIfEnv(s, "base_url", env, "KEYLATCH_INFISICAL_BASE_URL", "INFISICAL_API_URL")
			setIfEnv(s, "workspace_id", env, "KEYLATCH_INFISICAL_WORKSPACE_ID", "INFISICAL_WORKSPACE_ID")
			setIfEnv(s, "environment", env, "KEYLATCH_INFISICAL_ENVIRONMENT", "INFISICAL_ENVIRONMENT")
			setIfEnv(s, "secret_path", env, "KEYLATCH_INFISICAL_SECRET_PATH", "INFISICAL_SECRET_PATH")
		}

	case "bws":
		s["env"] = env
		if env != nil {
			setIfEnv(s, "project_id", env, "KEYLATCH_BWS_PROJECT_ID", "BWS_PROJECT_ID")
			setIfEnv(s, "server_url", env, "KEYLATCH_BWS_SERVER_URL")
			setIfEnv(s, "bin", env, "KEYLATCH_BWS_BIN")
		}

	case "sops":
		if env != nil {
			setIfEnv(s, "file", env, "KEYLATCH_SOPS_FILE")
			setIfEnv(s, "format", env, "KEYLATCH_SOPS_FORMAT")
			setIfEnv(s, "age_key_file", env, "KEYLATCH_SOPS_AGE_KEY_FILE", "SOPS_AGE_KEY_FILE")
			setIfEnv(s, "verify_mac", env, "KEYLATCH_SOPS_VERIFY_MAC")
		}

	case "op-connect":
		if env != nil {
			setIfEnv(s, "connect_url", env, "KEYLATCH_OP_CONNECT_URL", "OP_CONNECT_HOST")
			setIfEnv(s, "vault_id", env, "KEYLATCH_OP_CONNECT_VAULT_ID", "OP_CONNECT_VAULT_ID")
		}
	}

	return s
}

func setIfEnv(settings map[string]interface{}, key string, env llmcontext.Lookup, names ...string) {
	if existing, ok := settings[key]; ok {
		if v, ok := existing.(string); ok && v != "" {
			return
		}
	}
	for _, name := range names {
		if v := env(name); v != "" {
			settings[key] = v
			return
		}
	}
}
