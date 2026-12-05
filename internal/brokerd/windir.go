package brokerd

import "fmt"

// The owners the broker's Windows directories and presence keys may have: the
// Administrators group and SYSTEM. A directory a standard user made and still
// owns lets that user change its permissions, and a presence key it planted
// would let that user approve itself.
const (
	sidAdminsGroup = "S-1-5-32-544"
	sidLocalSystem = "S-1-5-18"
)

// vetOwnedByAdmin says why an existing path may not be used, or returns nil: it
// is a junction or another reparse point, which names some other directory, or
// its owner is not an administrator or SYSTEM. It never changes the path.
func vetOwnedByAdmin(path string, reparse bool, ownerSID string) error {
	switch {
	case reparse:
		return fmt.Errorf("%s is a junction or another link, so what it names is not touched: remove it as an administrator, then run the install again", path)
	case ownerSID != sidAdminsGroup && ownerSID != sidLocalSystem:
		return fmt.Errorf("%s is owned by %s, not by the Administrators or SYSTEM, so its owner could change who may use it: check who made it, remove it as an administrator, then run the install again", path, ownerSID)
	}
	return nil
}
