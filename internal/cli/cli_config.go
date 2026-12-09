package cli

import (
	"errors"
	"io/fs"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// loadCLIConfig loads the config file. Returns the default config on error.
func loadCLIConfig(_ *cobra.Command) config.Config {
	cfg, err := config.Load(paths.Config(llmcontext.DefaultLookup))
	if err != nil {
		return config.Default()
	}
	return cfg
}

// loadGatewayConfig loads the config file the gateway reads its backend from.
// A missing file yields the default config; a file that exists but cannot be
// read or decoded is an error, so the gateway never starts on a config it
// could not use.
func loadGatewayConfig() (config.Config, error) {
	cfg, err := config.Load(paths.Config(llmcontext.DefaultLookup))
	if errors.Is(err, fs.ErrNotExist) {
		return config.Default(), nil
	}
	return cfg, err
}
