//go:build darwin

package keys

import "path/filepath"

// keychainLayer is "on" in builds that are signed and notarized. Their
// designated requirement stays the same across upgrades, so the System
// keychain item can name the daemon without locking an upgraded binary out of
// its own root. Release builds set it with -ldflags "-X
// github.com/keylatch/keylatch/internal/brokerd/keys.keychainLayer=on".
var keychainLayer = "off"

// DefaultRootStore returns where the macOS broker keeps its device root: a
// file in the state directory owned by the daemon account, mode 0400. Uid
// separation is the boundary and the file carries no binding to a code
// identity, so unsigned and ad-hoc builds upgrade without losing the root.
// A signed build with the keychain layer on keeps the root in the System
// keychain instead.
func DefaultRootStore(stateDir, daemon string, own func(string) error) RootStore {
	if keychainLayer == "on" {
		if k := keychainRootStore(daemon); k != nil {
			return k
		}
	}
	return SealedFile{Path: filepath.Join(stateDir, "keys", "root.key"), Own: own}
}
