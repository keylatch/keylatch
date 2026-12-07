//go:build !windows

package main

// runPromptParts does nothing off Windows, where the secure password prompt
// has no parts of its own.
func runPromptParts() {}
