package main

import (
	"os"

	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/internal/control"
)

// newContained wires the contained runtime: the daemon's own keylatch binary is the sandbox
// helper, secret values come from the configured backend, and each run's
// private directories live in the daemon's state directory.
func newContained(socket, keylatchBin string, res vaultResolver) *control.ContainedConfig {
	cc := &control.ContainedConfig{
		Launcher: &contained.Native{Binary: keylatchBin, Cgroups: true},
		Values:   res.value,
		StateDir: containedStateDir(socket),
		Report:   contained.Probe,
	}
	if home, err := os.UserHomeDir(); err == nil {
		cc.Home, cc.ReadOnly = home, contained.ToolchainCaches(home)
	}
	return cc
}
