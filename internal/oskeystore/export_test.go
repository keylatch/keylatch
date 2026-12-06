package oskeystore

import "testing"

// AllowOSKeystore lets the calling test construct the platform stores; it does not make them reach a
// real keychain, which a test must bind itself to something private.
func AllowOSKeystore(t *testing.T) {
	t.Helper()
	testGuardOff.Store(true)
	t.Cleanup(func() { testGuardOff.Store(false) })
}
