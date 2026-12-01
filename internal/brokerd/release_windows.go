package brokerd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
)

// capabilityBound: a release names its service by account and program,
// not by a capability, so each enrolled unit stands alone.
const capabilityBound = false

// platformUnits is the service manager the broker asks about enrolled units.
func platformUnits() UnitInspector { return scmInspector{} }

// clientTokener reads the token of the client of a connection by impersonating
// it; *winpipe.Conn does.
type clientTokener interface {
	ClientToken() (user string, groups []string, err error)
}

// callerOf is what the broker proved about a peer that may not use it in
// general. The per-service SIDs come from the token of the connection itself,
// read after the request arrived, not from a process looked up by its id: the
// id could name another process by then, and a service's process token is not
// readable by every account. When the process token could be read it must say
// the same.
func callerOf(conn control.Conn, id *Identity) (serviceCaller, error) {
	t, ok := conn.(clientTokener)
	if !ok {
		return serviceCaller{}, errors.New("the connection cannot name the account of its client")
	}
	user, groups, err := t.ClientToken()
	if err != nil {
		return serviceCaller{}, fmt.Errorf("read the client's token: %w", err)
	}
	sids := serviceSIDs(user, groups)
	if id.SID != "" {
		p, ok := id.pin.(*winPin)
		if !strings.EqualFold(id.SID, user) || !ok || !sameSIDs(serviceSIDs(id.SID, p.proc.Groups()), sids) {
			return serviceCaller{}, errors.New("the client's token is not the token of the process that connected")
		}
	}
	return serviceCaller{UID: id.UID, Exe: id.Exe, ServiceSIDs: sids}, nil
}

func sameSIDs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, s := range a {
		if !containsFold(b, s) {
			return false
		}
	}
	return true
}

// bindService finds the enrollment a Windows service proves it holds. The
// service account's per-service SID, read from the client's token, names the
// enrolled service; the process has to run the executable the service control
// manager starts for it (the same file, not just the same spelling); and the
// service must still be configured as it was enrolled, executable content
// included. The capability is not part of the proof: a service has no
// credential store to hold one, and its SID cannot be taken by another
// account. A refusal is audited and returned as the response.
func (s *Server) bindService(ctx context.Context, c serviceCaller, res callerkind.Result, req brokerapi.Request) (Enrollment, string, *brokerapi.Response) {
	sr := req.Service
	deny := func(reason string) (Enrollment, string, *brokerapi.Response) {
		r := s.denyService(ctx, res, c, sr.Connection, reason)
		return Enrollment{}, "", &r
	}
	if len(c.ServiceSIDs) == 0 {
		return deny("the caller is not a Windows service with a per-service SID")
	}
	candidates := s.services().named(sr.Connection)
	if len(candidates) == 0 {
		return deny("no service is enrolled for the connection")
	}
	e, rec, why := matchService(candidates, c, sameImage)
	if why != "" {
		return deny(why)
	}
	if why := (&admin{s: s}).unitDrift(ctx, e, rec); why != "" {
		return deny(rec.Unit + ": " + why)
	}
	return e, rec.Unit, nil
}
