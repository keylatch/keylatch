package brokerd

import (
	"context"
	"crypto/hmac"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/exitcode"
)

// capabilityBound: a release proves its enrollment with the capability
// sealed for the units, so the units of an enrollment share one and
// enrolling again replaces them all.
const capabilityBound = true

// platformUnits is the service manager the broker asks about enrolled units.
func platformUnits() UnitInspector { return systemctlInspector{} }

// callerOf is what the broker proved about a peer that may not use it in
// general: the control group it was pinned in.
func callerOf(_ control.Conn, id *Identity) (serviceCaller, error) {
	return serviceCaller{UID: id.UID, Cgroup: id.Cgroup}, nil
}

// unitOfCgroup names the service unit a control group path belongs to: the
// innermost .service element, other than the user manager itself. user reports
// a unit of a user manager.
func unitOfCgroup(path string) (unit string, user, ok bool) {
	elems := strings.Split(strings.Trim(path, "/"), "/")
	for i := len(elems) - 1; i >= 0; i-- {
		e := elems[i]
		if !strings.HasSuffix(e, ".service") || strings.HasPrefix(e, "user@") {
			continue
		}
		for _, outer := range elems[:i] {
			if strings.HasPrefix(outer, "user@") {
				user = true
			}
		}
		return e, user, true
	}
	return "", false, false
}

// bindService finds the enrollment a systemd unit proves it holds: the peer's
// control group names the unit, the capability from its credential file
// matches, and the unit is still what was enrolled. A refusal is audited and
// returned as the response.
func (s *Server) bindService(ctx context.Context, c serviceCaller, res callerkind.Result, req brokerapi.Request) (Enrollment, string, *brokerapi.Response) {
	sr := req.Service
	deny := func(reason string) (Enrollment, string, *brokerapi.Response) {
		r := s.denyService(ctx, res, c, sr.Connection, reason)
		return Enrollment{}, "", &r
	}
	unit, user, ok := unitOfCgroup(c.Cgroup)
	if !ok {
		return deny("the caller is not in a systemd service unit")
	}
	// Several users may enroll the same connection name; the capability, a
	// random 256-bit value only the enrolling user's unit holds, names the
	// enrollment, and so its owner.
	candidates := s.services().named(sr.Connection)
	if len(candidates) == 0 {
		return deny("no unit is enrolled for the connection")
	}
	hash, err := s.services().capHash(sr.Capability)
	if err != nil {
		r := fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
		return Enrollment{}, "", &r
	}
	var e Enrollment
	found := false
	for _, cand := range candidates {
		if hmac.Equal([]byte(hash), []byte(cand.CapHash)) {
			e, found = cand, true
		}
	}
	if !found {
		return deny("the capability does not match")
	}
	var rec *unitRecord
	for i := range e.Units {
		if e.Units[i].Unit == unit {
			rec = &e.Units[i]
		}
	}
	switch {
	case rec == nil:
		return deny("the unit " + unit + " is not enrolled")
	case user != (e.Scope == "user") || (user && c.UID != e.Owner):
		return deny("the unit runs in another scope than it was enrolled in")
	}
	if why := (&admin{s: s}).unitDrift(ctx, e, *rec); why != "" {
		return deny(unit + ": " + why)
	}
	return e, unit, nil
}
