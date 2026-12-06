package kek

import (
	"runtime"
	"time"
)

// A locked keychain or Secret Service collection may show an unlock prompt,
// so allow time for a human to answer it.
const identityStoreTimeout = 60 * time.Second

// osKeyringDisabled reports that no OS keyring may be used. Only the
// end-to-end test build sets it.
var osKeyringDisabled = func() bool { return false }

// plainMacIdentity keeps the macOS vault identity in a plain login keychain item, which macOS releases to the
// program that created it without the keychain password. Only the end-to-end test build sets it, for CI machines
// where nobody can answer the password dialog.
var plainMacIdentity = func() bool { return false }

// identityGOOS is the platform whose identity store DefaultIdentityStore returns. Tests replace it.
var identityGOOS = runtime.GOOS

// DefaultIdentityStore returns the OS keyring for this platform, or nil when
// none is supported or reachable from this session.
func DefaultIdentityStore() IdentityStore {
	if osKeyringDisabled() {
		return nil
	}
	switch identityGOOS {
	case "darwin":
		return newMacIdentityStore()
	case "linux", "freebsd", "openbsd", "netbsd":
		return newSecretServiceIdentityStore()
	case "windows":
		return platformIdentityStore()
	}
	return nil
}
