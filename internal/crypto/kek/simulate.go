//go:build keylatch_testhooks

package kek

import "github.com/keylatch/keylatch/internal/oskeystore"

// SimulateMacKeychain, built only with the keylatch_testhooks tag, makes DefaultIdentityStore return the macOS store over the given keychains on any
// platform: plain is the login keychain, prompt the password-on-read view of it. Tests of other packages
// use it to count the reads that would each show a password dialog. The returned function undoes it.
func SimulateMacKeychain(plain, prompt oskeystore.Store) (restore func()) {
	prevOS, prevPrompt, prevGOOS := openOSKeystore, openPasswordPromptStore, goosOverride
	openOSKeystore = func() (oskeystore.Store, error) { return plain, nil }
	openPasswordPromptStore = func() (oskeystore.Store, error) { return prompt, nil }
	goosOverride = "darwin"
	forgetHeldIdentities()
	return func() {
		openOSKeystore, openPasswordPromptStore, goosOverride = prevOS, prevPrompt, prevGOOS
		forgetHeldIdentities()
	}
}

func forgetHeldIdentities() {
	heldIdentities.Lock()
	defer heldIdentities.Unlock()
	for account := range heldIdentities.byAccount {
		dropHeldLocked(account)
	}
}
