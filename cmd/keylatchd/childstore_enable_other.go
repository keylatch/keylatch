//go:build !unix

package main

import (
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// enableChildStore does nothing off Unix: the served verbs open the vault
// themselves, as they always did.
func enableChildStore(*control.Config, llmcontext.Lookup) func() { return func() {} }
