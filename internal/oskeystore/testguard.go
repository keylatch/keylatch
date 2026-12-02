package oskeystore

import (
	"os"
	"testing"
)

// testGuardOff lifts the guard for this package's own tests, which bind throwaway keychains, a private
// Secret Service or fakes themselves and construct the platform stores without touching the OS.
var testGuardOff bool

// testGuard makes the platform stores fail under "go test" so no test reaches the runner's real keychain
// or a prompt. KEYLATCH_TEST_OS_KEYSTORE=1 opts a live test in.
func testGuard() error {
	if !testing.Testing() || testGuardOff || os.Getenv("KEYLATCH_TEST_OS_KEYSTORE") == "1" {
		return nil
	}
	return &UnavailableError{Reason: "tests must not reach the OS keychain: use oskeystoretest.NewFake, or set KEYLATCH_TEST_OS_KEYSTORE=1 for a live test"}
}
