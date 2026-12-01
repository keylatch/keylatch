package keychain

import (
	"context"
	"fmt"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/oskeystore"
)

// openOSKeystore is replaced in tests.
var openOSKeystore = oskeystore.Default

// legacySettings are keys older releases wrote; they are accepted and ignored.
var legacySettings = map[string]bool{"keychain_path": true, "lock_path": true, "security_bin": true}

func init() {
	if err := backend.Default.Register("keychain", keychainFactory); err != nil {
		backend.AppendRegistrationError(fmt.Errorf("backend/keychain: %w", err))
	}
}

func keychainFactory(_ context.Context, cfg backend.BackendConfig) (backend.Backend, error) {
	var legacyPath string
	for k, v := range backend.StripNonStringSettings(cfg.Settings) {
		if !legacySettings[k] {
			return nil, fmt.Errorf("keychain backend: unknown setting %q", k)
		}
		if s, ok := v.(string); ok && k == "keychain_path" {
			legacyPath = s
		}
	}
	return Open(Options{LegacyDBPath: legacyPath})
}
