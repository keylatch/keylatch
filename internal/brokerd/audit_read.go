package brokerd

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/audit/fields"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/exitcode"
)

// eventsBudget keeps an audit.events answer well under the frame limit.
const eventsBudget = 768 << 10

// uidAudit records every event with the numeric id of the user it is for, so
// that audit.events can return a user their own events and nobody else's. The
// id is set here and overwrites whatever the event carried; no caller picks it.
// It also satisfies the gateway's audit sink.
type uidAudit struct {
	next func() audit.Emitter
	uid  uint32
}

func stampUID(next audit.Emitter, uid uint32) audit.Emitter {
	if next == nil {
		return nil
	}
	return uidAudit{next: func() audit.Emitter { return next }, uid: uid}
}

// auditFor is the daemon's audit log as seen by one user's events.
func (s *Server) auditFor(uid uint32) audit.Emitter {
	return uidAudit{next: func() audit.Emitter { return s.cfg.Audit }, uid: uid}
}

func (u uidAudit) Emit(ctx context.Context, e audit.Event) error {
	extra := make(map[string]any, len(e.Extra)+1)
	for k, v := range e.Extra {
		extra[k] = v
	}
	extra[fields.UIDKey] = u.uid
	e.Extra = extra
	next := u.next()
	if next == nil {
		return audit.ErrNotConfigured
	}
	return next.Emit(ctx, e)
}

func (u uidAudit) Log(ctx context.Context, e audit.Event) error { return u.Emit(ctx, e) }

func (u uidAudit) Ready() error { return audit.Ready(u.next()) }

// eventUID is the user an event was recorded for, as it reads back from the
// log. An event with no uid, such as one written before events carried it or
// one of the daemon itself, belongs to no user.
func eventUID(e audit.Event) (uint32, bool) {
	n, ok := e.Extra[fields.UIDKey].(float64)
	if !ok || n < 0 || n > 1<<32-1 || n != float64(uint32(n)) {
		return 0, false
	}
	return uint32(n), true
}

var errAuditUnreadable = errors.New("the audit log cannot be read")

// auditEvents answers a user with their own events: those stamped with the uid
// the daemon identified for this connection, never one the client names.
func (a *admin) auditEvents(peer control.Peer, req brokerapi.Request) brokerapi.Response {
	if a.s.cfg.AuditScan == nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errAuditUnreadable)
	}
	var since time.Time
	if req.Since != nil {
		since = *req.Since
	}
	all, err := a.s.cfg.AuditScan(since)
	if err != nil {
		slog.Error("brokerd cannot read the audit log", "error", err)
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errAuditUnreadable)
	}
	limit := req.Limit
	if limit == 0 {
		limit = brokerapi.DefaultAuditEvents
	}
	var mine []audit.Event
	for _, e := range all {
		if uid, ok := eventUID(e); ok && uid == peer.UID {
			mine = append(mine, e)
		}
	}
	if len(mine) > limit {
		mine = mine[len(mine)-limit:]
	}
	events, cut := fitFrame(mine)
	return brokerapi.Response{OK: true, Events: events, EventsTruncated: cut}
}

// fitFrame keeps the newest events whose encoding fits eventsBudget.
func fitFrame(events []audit.Event) ([]audit.Event, bool) {
	size := 0
	for i := len(events) - 1; i >= 0; i-- {
		b, _ := json.Marshal(events[i])
		if size += len(b) + 1; size > eventsBudget {
			return events[i+1:], true
		}
	}
	return events, false
}

// auditVerify checks the broker's chain and answers with the summary alone.
func (a *admin) auditVerify() brokerapi.Response {
	if a.s.cfg.AuditVerify == nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errAuditUnreadable)
	}
	r, err := a.s.cfg.AuditVerify()
	if err != nil {
		slog.Error("brokerd cannot verify the audit log", "error", err)
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errAuditUnreadable)
	}
	return brokerapi.Response{OK: true, AuditVerify: &brokerapi.AuditVerify{
		TotalLines: r.TotalLines, Verified: r.Verified, FirstBadLine: r.FirstBadLine, Reason: r.FirstBadReason,
	}}
}
