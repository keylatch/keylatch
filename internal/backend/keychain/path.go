package keychain

import (
	"fmt"
	"os"
	"path/filepath"
)

// DefaultDBPath returns where older releases kept their dedicated keychain
// database (~/.keylatch/keylatch.keychain-db). Open refuses while it exists.
func DefaultDBPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("keychain: resolve home: %w", err)
	}
	return filepath.Join(home, ".keylatch", "keylatch.keychain-db"), nil
}
