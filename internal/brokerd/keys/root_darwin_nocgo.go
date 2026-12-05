//go:build darwin && !cgo

package keys

// keychainRootStore is unavailable without the Security framework, so the
// root stays in its file.
func keychainRootStore(string) RootStore { return nil }
