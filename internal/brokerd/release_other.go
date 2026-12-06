//go:build !linux && !windows && !darwin

package brokerd

import (
	"context"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
)

// capabilityBound: a release names its service by account and program,
// not by a capability, so each enrolled unit stands alone.
const capabilityBound = false

func platformUnits() UnitInspector { return systemctlInspector{} }

func callerOf(_ control.Conn, id *Identity) (serviceCaller, error) {
	return serviceCaller{UID: id.UID}, nil
}

// bindService refuses: no service manager is bound to on this system.
func (s *Server) bindService(ctx context.Context, c serviceCaller, res callerkind.Result, req brokerapi.Request) (Enrollment, string, *brokerapi.Response) {
	r := s.denyService(ctx, res, c, req.Service.Connection, "service credentials are not supported on this system")
	return Enrollment{}, "", &r
}
