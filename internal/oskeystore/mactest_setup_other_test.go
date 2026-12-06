//go:build !(darwin && cgo && keylatch_mactest)

package oskeystore

import (
	"errors"
	"os"
	"runtime"
)

// prepareMacTests refuses a macOS run that asks for the keychain tests but was built without them,
// which would otherwise pass with nothing run.
func prepareMacTests() error {
	if os.Getenv("KEYLATCH_TEST_MACOS_KEYCHAIN") == "1" && runtime.GOOS == "darwin" {
		return errors.New("KEYLATCH_TEST_MACOS_KEYCHAIN=1 needs CGO_ENABLED=1 and -tags keylatch_mactest")
	}
	return nil
}
