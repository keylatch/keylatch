package onboardsys

// The rights that let a holder change an object or what it protects: write
// data, append, write extended attributes, delete child, write attributes,
// delete, change the permissions, take ownership, and the generic write and
// all rights.
const (
	changeRights    = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000
	inheritOnlyFlag = 0x08
)

// The entry types of a DACL that the check reads.
const (
	aceAccessAllowed      = 0x0
	aceAccessDenied       = 0x1
	aceAccessDeniedObject = 0x6
	aceAccessDeniedCbk    = 0xA
	aceAccessDeniedCbkObj = 0xC
)

type aceVerdict int

const (
	// aceCheckSID means the entry grants rights the check must attribute to its SID.
	aceCheckSID aceVerdict = iota
	// aceIgnore means the entry cannot give anyone a right over the object.
	aceIgnore
	// aceUnknown means the entry is of a kind the check cannot read, which it
	// treats as unsafe.
	aceUnknown
)

// classifyACE decides how the check treats one entry of a DACL. Only the plain
// allow entry is understood; denying entries can only take rights away, and an
// entry that applies to children alone does not touch the object. Any other
// kind (a callback or an object-specific allow entry, or a type not known here)
// could grant a right, so it fails closed.
func classifyACE(aceType, flags byte, mask uint32) aceVerdict {
	switch aceType {
	case aceAccessDenied, aceAccessDeniedObject, aceAccessDeniedCbk, aceAccessDeniedCbkObj:
		return aceIgnore
	case aceAccessAllowed:
		if flags&inheritOnlyFlag != 0 || mask&changeRights == 0 {
			return aceIgnore
		}
		return aceCheckSID
	}
	return aceUnknown
}
