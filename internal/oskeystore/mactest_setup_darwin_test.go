//go:build darwin && cgo && keylatch_mactest

package oskeystore

import "os"

// prepareMacTests makes a keychain call of the test process fail instead of showing a dialog nobody answers;
// a person who answers the prompts sets KEYLATCH_TEST_MACOS_INTERACTIVE=1, and a child process that checks
// keylatch's calls with dialogs allowed, as keylatch runs, sets KEYLATCH_TEST_MACOS_DIALOGS=allowed.
func prepareMacTests() error {
	if os.Getenv("KEYLATCH_TEST_MACOS_KEYCHAIN") == "1" && os.Getenv("KEYLATCH_TEST_MACOS_INTERACTIVE") != "1" &&
		os.Getenv("KEYLATCH_TEST_MACOS_DIALOGS") != "allowed" {
		return disableUserInteraction()
	}
	return nil
}
