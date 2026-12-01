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

// DefaultIdentityStore returns the OS keyring for this platform, or nil when
// none is supported or reachable from this session.
func DefaultIdentityStore() IdentityStore {
	if osKeyringDisabled() {
		return nil
	}
	switch runtime.GOOS {
	case "darwin":
		return newOSIdentityStore("macos-keychain", confirmVaultIdentity, macOSLegacyIdentities)
	case "linux", "freebsd", "openbsd", "netbsd":
		return newOSIdentityStore("secret-service", nil, nil)
	case "windows":
		return platformIdentityStore()
	}
	return nil
}
