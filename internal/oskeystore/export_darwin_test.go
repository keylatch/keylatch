//go:build darwin && cgo

package oskeystore

// Exported for the external contract test, which cannot reach the unexported constructor.
var NewTestKeychain = newTestKeychain

// PromptStoreOn returns the password-on-read store over the keychain a store from NewTestKeychain uses.
var PromptStoreOn = promptStoreOn

// PromptStoreWithoutGUI is PromptStoreOn for a session that cannot show a dialog.
var PromptStoreWithoutGUI = promptStoreWithoutGUI

// SessionHasGUI asks the OS whether this process runs in a session that can show a dialog.
var SessionHasGUI = sessionHasGUI
