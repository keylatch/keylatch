package onboardsys

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/bootstrap"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
)

// vaultBackends maps the wizard's vault ids to the backend names of the
// configuration file.
var vaultBackends = map[string]string{"keychain": "keychain", "1password": "op", "bitwarden": "bw"}

// VaultState is what the machine says about one of the vaults the wizard offers.
type VaultState struct {
	ID string `json:"id"`
	// Installed is whether the vault's command line tool is on the PATH. The
	// OS keychain has none and is always installed.
	Installed bool `json:"installed"`
	// SignedIn is whether the vault is unlocked for keylatch to use.
	SignedIn bool `json:"signed_in"`
	// Configured is whether keylatch already keeps its keys in this vault.
	Configured bool `json:"configured"`
}

// ConfiguredVault returns the wizard id of the vault keylatch keeps its keys
// in, or "" when none is set up or the configured backend is not one of the
// three the wizard offers.
func (s *System) ConfiguredVault() string {
	cfg, err := config.Load(paths.Config(s.lookup()))
	if err != nil {
		return ""
	}
	for id, name := range vaultBackends {
		if cfg.Backend == name {
			return id
		}
	}
	return ""
}

// VaultStates returns the three vaults in the order the wizard shows them:
// the OS keychain, 1Password, Bitwarden.
func (s *System) VaultStates(ctx context.Context) []VaultState {
	configured := s.ConfiguredVault()
	out := []VaultState{{ID: "keychain", Installed: true, SignedIn: true, Configured: configured == "keychain"}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	op := VaultState{ID: "1password", Configured: configured == "1password"}
	if _, err := s.lookPath("op"); err == nil {
		op.Installed = true
		_, werr := s.run(ctx, "op", "whoami")
		op.SignedIn = werr == nil
	}
	bw := VaultState{ID: "bitwarden", Configured: configured == "bitwarden"}
	if _, err := s.lookPath("bw"); err == nil {
		bw.Installed = true
		bw.SignedIn = bitwardenUnlocked(s.run(ctx, "bw", "status"))
	}
	return append(out, op, bw)
}

func bitwardenUnlocked(out []byte, err error) bool {
	if err != nil {
		return false
	}
	var st struct {
		Status string `json:"status"`
	}
	return json.Unmarshal(out, &st) == nil && st.Status == "unlocked"
}

// ChooseVault sets keylatch up to keep its keys in the vault. The error is an
// *onboarding.NextStepError.
func (s *System) ChooseVault(ctx context.Context, id string) error {
	name, ok := vaultBackends[id]
	if !ok {
		return onboarding.ErrVaultUnknown
	}
	if id != "keychain" {
		for _, v := range s.VaultStates(ctx) {
			if v.ID != id {
				continue
			}
			if !v.Installed {
				return onboarding.ErrVaultNotFound
			}
			if !v.SignedIn {
				return onboarding.ErrVaultLocked
			}
		}
	}
	_, err := bootstrap.Run(ctx, bootstrap.Options{Backend: name, Env: s.lookup()})
	if err == nil {
		return nil
	}
	var unsupported *backend.UnsupportedError
	switch {
	case errors.As(err, &unsupported):
		return onboarding.ErrVaultUnknown.With(err)
	case id == "keychain":
		return onboarding.ErrKeychainUnavailable.With(err)
	case strings.Contains(err.Error(), "not found"):
		return onboarding.ErrVaultNotFound.With(err)
	}
	return onboarding.ErrVaultLocked.With(err)
}
