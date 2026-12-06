package brokerd

import (
	"fmt"
	"strings"
)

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

// aceFacts is one allow entry of a DACL, as read from the descriptor.
type aceFacts struct {
	SID  string
	Mask uint32
	// InheritOnly marks an entry that applies to what is inside, not to the object.
	InheritOnly bool
}

// The access bits that change a file or a directory, or who may.
const dirWriteRights = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000

// vetAdminDirACL says why the descriptor of the presence directory is not the one
// the install made, or returns nil: its owner is an administrator or SYSTEM, it
// does not inherit, only SYSTEM and the Administrators can change it, and nobody
// but the service has even read access besides them.
func vetAdminDirACL(path, ownerSID string, protected bool, aces []aceFacts, serviceSID string) error {
	if err := vetOwnedByAdmin(path, false, ownerSID); err != nil {
		return err
	}
	if !protected {
		return fmt.Errorf("%s inherits permissions from the folder above it, which the install does not set", path)
	}
	for _, a := range aces {
		if a.InheritOnly {
			continue
		}
		admin := a.SID == sidAdminsGroup || a.SID == sidLocalSystem
		switch {
		case admin:
		case strings.EqualFold(a.SID, serviceSID) && a.Mask&dirWriteRights == 0:
		default:
			return fmt.Errorf("%s lets %s (access %#x) use it: only the Administrators, SYSTEM and, to read, the broker service may", path, a.SID, a.Mask)
		}
	}
	return nil
}
