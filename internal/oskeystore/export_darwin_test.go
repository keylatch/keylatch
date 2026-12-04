//go:build darwin && cgo && keylatch_mactest

package oskeystore

// Exported for the external contract test, which cannot reach the unexported constructor.
var NewTestKeychain = newTestKeychain

// OpenTestKeychain opens a throwaway keychain file another test process created.
var OpenTestKeychain = openTestKeychain

// PromptStoreOn returns the password-on-read store over the keychain a store from NewTestKeychain uses.
var PromptStoreOn = promptStoreOn

// PromptStoreWithoutGUI is PromptStoreOn for a session that cannot show a dialog.
var PromptStoreWithoutGUI = promptStoreWithoutGUI

// SessionHasGUI asks the OS whether this process runs in a session that can show a dialog.
var SessionHasGUI = sessionHasGUI

// UsesDefaultKeychain reports whether a store from NewTestKeychain or PromptStoreOn resolves to the user's
// default keychain instead of a throwaway one.
func UsesDefaultKeychain(s Store) bool {
	if p, ok := s.(*passwordPromptKeychain); ok {
		return p.keychain == nil
	}
	return s.(*loginKeychain).keychain == nil
}

// ACLReport describes every entry of an item's access list in a throwaway keychain, without reading the value.
var ACLReport = aclReport

// DialogsAllowed reports whether keychain dialogs are switched on for this process.
var DialogsAllowed = dialogsAllowed

// DisableUserInteraction makes keychain calls of this process fail instead of showing a dialog.
var DisableUserInteraction = disableUserInteraction
