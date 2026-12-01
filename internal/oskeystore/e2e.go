//go:build keylatch_e2e

package oskeystore

import "os"

func e2eDisabled() error {
	if os.Getenv("KEYLATCH_E2E_NO_OS_KEYRING") != "" {
		return &UnavailableError{Reason: "the OS keychain is disabled for this test build"}
	}
	return nil
}
