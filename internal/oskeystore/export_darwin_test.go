//go:build darwin && cgo

package oskeystore

// Exported for the external contract test, which cannot reach the unexported constructor.
var NewTestKeychain = newTestKeychain
