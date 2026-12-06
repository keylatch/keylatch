//go:build keylatch_e2e

package kek

import "os"

// The end-to-end suite runs on CI machines whose OS keyring may block on an
// unlock prompt. This file is compiled only into the binary that suite builds
// with -tags keylatch_e2e; a release binary has no such variable.
func init() { applyE2EEnvironment() }

// applyE2EEnvironment turns on the test-only switches the environment asks for.
func applyE2EEnvironment() {
	if os.Getenv("KEYLATCH_E2E_NO_OS_KEYRING") != "" {
		osKeyringDisabled = func() bool { return true }
	}
	// A macOS CI machine cannot answer the keychain password dialog, so the suite keeps the vault identity in a
	// plain item of its throwaway keychain. The password-on-read item is covered by the darwin unit tests and
	// the manual check on a Mac.
	if os.Getenv("KEYLATCH_E2E_PLAIN_KEYCHAIN_IDENTITY") != "" {
		plainMacIdentity = func() bool { return true }
	}
}
