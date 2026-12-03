//go:build !windows

package brokerd

import "github.com/keylatch/keylatch/internal/contained"

// verifyRootOwned fails unless the program and the directories above it are
// root's and closed to writers.
func verifyRootOwned(path, stop string, uid uint32) error {
	return contained.VerifyRootOwned(path, stop, uid)
}
