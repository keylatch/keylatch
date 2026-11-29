//go:build darwin && !cgo

package brokerd

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"time"
)

// checkCodeRequirement reports whether the process the audit token names
// satisfies the code requirement. Without the Security framework (a build with
// no cgo) it asks the codesign tool about the live process by its process id,
// which the audit token carries; the connection's identity has been checked
// against that process just before.
func checkCodeRequirement(audit []byte, requirement string) error {
	if len(audit) != 32 {
		return errors.New("the audit token is not 32 bytes")
	}
	slog.Warn("checking a service's code requirement with the codesign tool: this build has no cgo, so the Security framework is not used; release builds must be built with cgo")
	pid := int(binary.NativeEndian.Uint32(audit[20:24]))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return (&Codesign{Run: ExecRunner{}}).Satisfies(ctx, pid, "", requirement)
}

// executableOfAudit names no executable without the Security framework.
func executableOfAudit([]byte) (string, error) {
	return "", errors.New("the executable of an audit token needs a build with cgo")
}
