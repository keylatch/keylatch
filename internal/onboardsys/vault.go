package onboardsys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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

// configuredBackend returns the backend named in the configuration file, "" when
// there is no file yet, and an error when the file cannot be read: a vault is not
// chosen on top of a configuration that could not be looked at.
func (s *System) configuredBackend() (string, error) {
	path := paths.Config(s.lookup())
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	cfg, err := config.Load(path)
	if err != nil {
		return "", err
	}
	return cfg.Backend, nil
}

// VaultStates returns the three vaults in the order the wizard shows them:
// the OS keychain, 1Password, Bitwarden.
func (s *System) VaultStates(ctx context.Context) []VaultState {
	configured := s.ConfiguredVault()
	out := []VaultState{{ID: "keychain", Installed: true, SignedIn: true, Configured: configured == "keychain"}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	op := VaultState{ID: "1password", Configured: configured == "1password"}
	if path, err := s.lookPath("op"); err == nil {
		op.Installed = true
		_, werr := s.run(ctx, path, s.vaultEnv(opEnv), "whoami")
		op.SignedIn = werr == nil || s.lookup()("OP_SERVICE_ACCOUNT_TOKEN") != ""
	}
	bw := VaultState{ID: "bitwarden", Configured: configured == "bitwarden"}
	if path, err := s.lookPath("bw"); err == nil {
		bw.Installed = true
		bw.SignedIn = bitwardenUnlocked(s.run(ctx, path, s.vaultEnv(bwEnv), "status"))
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

// The variables a vault's own tool reads, besides HOME. A tool is run with
// these and nothing else of the app's environment.
var (
	opEnv = []string{"OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_HOST", "OP_CONNECT_TOKEN", "OP_ACCOUNT"}
	bwEnv = []string{"BW_SESSION", "BW_CLIENTID", "BW_CLIENTSECRET", "BITWARDENCLI_APPDATA_DIR"}
)

// vaultEnv is the environment of a vault tool: HOME (and the Windows profile
// variables the tool needs to find its sign-in) plus the tool's own variables.
func (s *System) vaultEnv(own []string) []string {
	var env []string
	look := s.lookup()
	for _, k := range append([]string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SystemRoot", "XDG_CONFIG_HOME"}, own...) {
		if v := look(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// ChooseVault sets keylatch up to keep its keys in the vault. The error is an
// *onboarding.NextStepError.
func (s *System) ChooseVault(ctx context.Context, id string) error {
	name, ok := vaultBackends[id]
	if !ok {
		return onboarding.ErrVaultUnknown
	}
	current, err := s.configuredBackend()
	if err != nil {
		return onboarding.ErrConfigUnreadable.With(err)
	}
	if current != "" && current != name {
		return onboarding.ErrVaultAlreadySet.With(fmt.Errorf("the vault is already %s", current))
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
	_, err = bootstrap.Run(ctx, bootstrap.Options{Backend: name, Env: s.lookup()})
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
