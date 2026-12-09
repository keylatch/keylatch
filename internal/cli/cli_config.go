package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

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

// loadGatewayConfig loads the config file the gateway reads its backend from,
// with the checks the operator config gets: a regular file, owned by the
// current user and not writable by group or others. A missing file yields the
// default config; a file that exists but cannot be used is an error, so the
// gateway never starts on a config it could not read.
func loadGatewayConfig() (config.Config, error) {
	path := paths.Config(llmcontext.DefaultLookup)
	data, err := readOperatorFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return config.Default(), nil
	}
	if err != nil {
		return config.Config{}, describeConfigError(path, err)
	}
	cfg, err := config.LoadBytes(path, data)
	if err != nil {
		return config.Config{}, describeConfigError(path, err)
	}
	return cfg, nil
}

// describeConfigError says what is wrong with a config file the gateway
// refuses to start on and how to recover, without echoing file content.
func describeConfigError(path string, err error) error {
	var vm *config.VersionMismatch
	msg := err.Error()
	switch {
	case errors.As(err, &vm):
		return fmt.Errorf("%w; fix: set \"version\" to %d in %s, or move the file aside (mv %s %s.bak) and run `keylatch gateway apply -f FILE`", err, vm.Want, path, path, path)
	case strings.Contains(msg, "writable by group or others"):
		return fmt.Errorf("%w; fix: chmod 600 %s", err, path)
	case strings.Contains(msg, "not owned by the current user"):
		return fmt.Errorf("%w; fix: make the current user the owner (chown \"$USER\" %s, as root if needed)", err, path)
	case strings.Contains(msg, "not a regular file"):
		return fmt.Errorf("%w; fix: replace it with a regular file; a symlink or directory is refused", err)
	case strings.Contains(msg, "unknown field"):
		return fmt.Errorf("%w; fix: remove or correct that field in %s, or move the file aside (mv %s %s.bak) and run `keylatch gateway apply -f FILE`", err, path, path, path)
	case strings.Contains(msg, "decode config"):
		return fmt.Errorf("%w; fix: correct the JSON in %s, or move the file aside (mv %s %s.bak) and run `keylatch gateway apply -f FILE`", err, path, path, path)
	}
	return fmt.Errorf("%w; fix: correct %s, or move it aside (mv %s %s.bak) and run `keylatch gateway apply -f FILE`", err, path, path, path)
}
