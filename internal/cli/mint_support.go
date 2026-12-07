package cli

import (
	"errors"
	"io/fs"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/paths"
)

const mintCapability = "tokens.mint"

// Replaced in tests.
var mintPolicyConfig = operatorConfig

func githubAppMintPolicy(cfg config.Config, connection string) *config.GitHubAppMintPolicy {
	cp, ok := cfg.Connections[connection]
	if !ok || cp.Mint == nil {
		return nil
	}
	return cp.Mint.GitHubApp
}

// operatorConfig reads the operator's default config file only: the
// KEYLATCH_CONFIG and directory overrides are caller-controlled and must not
// widen what can be minted. A missing file yields an empty config.
func operatorConfig() (config.Config, error) {
	home, err := operatorHome()
	if err != nil {
		return config.Config{}, err
	}
	path := paths.DefaultConfig(home)
	data, err := readOperatorFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return config.Config{}, nil
	}
	if err != nil {
		return config.Config{}, err
	}
	return config.LoadBytes(path, data)
}
