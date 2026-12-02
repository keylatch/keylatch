package oskeystore

import (
	"os"
	"sync/atomic"
	"testing"
)

// testGuardOff is lifted per test (see AllowOSKeystore) by the tests that bind a private Secret Service or only
// construct a platform store.
var testGuardOff atomic.Bool

// testGuard makes the platform stores fail under "go test" so no test reaches the runner's real keychain
// or a prompt. KEYLATCH_TEST_OS_KEYSTORE=1 opts a live test in.
func testGuard() error {
	if !testing.Testing() || testGuardOff.Load() || os.Getenv("KEYLATCH_TEST_OS_KEYSTORE") == "1" {
		return nil
	}
	return &UnavailableError{Reason: "tests must not reach the OS keychain: use oskeystoretest.NewFake, or set KEYLATCH_TEST_OS_KEYSTORE=1 for a live test"}
}
