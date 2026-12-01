//go:build darwin && cgo

package oskeystore

// Exported for the external contract test, which cannot reach the unexported constructor.
var NewTestKeychain = newTestKeychain

// PromptStoreOn returns the password-on-read store over the keychain a store from NewTestKeychain uses.
var PromptStoreOn = promptStoreOn
