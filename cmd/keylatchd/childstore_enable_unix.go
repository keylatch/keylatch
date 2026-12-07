//go:build unix

package main

import (
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// enableChildStore lets the verbs run for a human caller read the vault through
// the daemon, and returns the function that releases it. Only the verbs of a
// caller classified as human get it: the others open the vault themselves, so a
// per-process dialog stays their consent gate.
func enableChildStore(cfg *control.Config, lookup llmcontext.Lookup) func() {
	store := newDaemonStore(lookup)
	cfg.ChildStore = store
	cfg.ChildStoreHumansOnly = true
	return store.close
}
