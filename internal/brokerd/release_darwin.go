package brokerd

import (
	"context"
	"encoding/binary"
	"errors"
	"os"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
)

// capabilityBound: a release names its service by account and program,
// not by a capability, so each enrolled unit stands alone.
const capabilityBound = false

// platformUnits is the service manager the broker asks about enrolled
// services: the accounts, LaunchDaemons and programs of macOS.
func platformUnits() UnitInspector { return newMacInspector() }

// callerOf is what the broker proved about a peer that may not use it in
// general: the uid and the audit token the kernel attached to the connection,
// and the executable of the process they name.
func callerOf(_ control.Conn, id *Identity) (serviceCaller, error) {
	p, ok := id.pin.(*macPin)
	if !ok {
		return serviceCaller{}, errors.New("the connection's peer was not identified by its audit token")
	}
	audit := make([]byte, 0, 4*len(p.tok))
	for _, w := range p.tok {
		audit = binary.NativeEndian.AppendUint32(audit, w)
	}
	exe := id.Exe
	if exe == "" {
		// The kernel tells only root, and the process's own account, where a
		// process was started from; the Security framework names the code.
		exe, _ = executableOfAudit(audit)
	}
	return serviceCaller{UID: id.UID, Exe: exe, Audit: audit, ParentPID: id.ParentPID}, nil
}

// sameFile reports whether two paths name one file.
func sameFile(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	return err == nil && os.SameFile(fa, fb)
}

// bindService finds the enrollment a macOS service proves it holds; see
// bindMacService.
func (s *Server) bindService(ctx context.Context, c serviceCaller, res callerkind.Result, req brokerapi.Request) (Enrollment, string, *brokerapi.Response) {
	return s.bindMacService(ctx, c, res, req, sameFile, checkCodeRequirement)
}
