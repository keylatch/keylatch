package brokerd

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/audit/fields"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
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

// stampedKey marks a context that uidAudit made, so the daemon's own emitter
// can tell an event stamped for a user from one that merely carries a uid.
type stampedKey struct{}

// daemonAudit is the daemon's emitter. An event that reaches it without having
// passed through uidAudit loses any uid it carries, so no daemon-level event
// can be read as a user's.
type daemonAudit struct{ next audit.Emitter }

func (d daemonAudit) Emit(ctx context.Context, e audit.Event) error {
	if _, ok := e.Extra[fields.UIDKey]; ok && ctx.Value(stampedKey{}) == nil {
		extra := maps.Clone(e.Extra)
		delete(extra, fields.UIDKey)
		e.Extra = extra
	}
	return d.next.Emit(ctx, e)
}

func (d daemonAudit) Ready() error { return audit.Ready(d.next) }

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
	return next.Emit(context.WithValue(ctx, stampedKey{}, true), e)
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

// auditThrottle bounds audit reads, which scan the log: each user may make
// about two a second in bursts of five, one scan of a user runs at a time, and
// at most maxAuditScans run across the daemon, so one user cannot hold the log
// against the others. A read over any limit is refused, never queued.
type auditThrottle struct {
	mu       sync.Mutex
	buckets  map[uint32]bucket
	scanning map[uint32]bool
}

// maxAuditScans is how many audit scans may run at once across all users.
const maxAuditScans = 4

type bucket struct {
	tokens float64
	at     time.Time
}

const (
	auditReadsPerSecond = 2.0
	auditReadBurst      = 5.0
)

// admit takes a token for uid and a scan slot: the user's own, and one of the
// maxAuditScans of the daemon. The release func frees the slot.
func (t *auditThrottle) admit(uid uint32, now time.Time) (release func(), ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.buckets == nil {
		t.buckets = map[uint32]bucket{}
		t.scanning = map[uint32]bool{}
	}
	b, seen := t.buckets[uid]
	if !seen {
		b = bucket{tokens: auditReadBurst, at: now}
	}
	b.tokens = min(auditReadBurst, b.tokens+max(0, now.Sub(b.at).Seconds())*auditReadsPerSecond)
	b.at = now
	if ok = b.tokens >= 1; ok {
		b.tokens--
	}
	t.buckets[uid] = b
	if !ok || t.scanning[uid] || len(t.scanning) >= maxAuditScans {
		return nil, false
	}
	t.scanning[uid] = true
	return func() {
		t.mu.Lock()
		delete(t.scanning, uid)
		t.mu.Unlock()
	}, true
}

// auditRead serves audit.events and audit.verify. The log belongs to the
// service account, so an agent session cannot read the trail: it would learn
// which prompts the person approved and which signals classified it.
func (a *admin) auditRead(peer control.Peer, res callerkind.Result, req brokerapi.Request) brokerapi.Response {
	if !res.MayAskPresence() {
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, errors.New("an agent session cannot read the audit log"+agentSessionHint()))
	}
	release, ok := a.s.audits.admit(peer.UID, a.s.cfg.Now())
	if !ok {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errors.New(brokerapi.AuditBusy))
	}
	defer release()
	if req.Op == brokerapi.OpAuditVerify {
		return a.auditVerify()
	}
	return a.auditEvents(peer, req)
}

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

// auditVerify checks the broker's chain and answers whether it holds and, if
// not, at which line. What failed stays in the daemon's log.
func (a *admin) auditVerify() brokerapi.Response {
	if a.s.cfg.AuditVerify == nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errAuditUnreadable)
	}
	r, err := a.s.cfg.AuditVerify()
	if err != nil {
		slog.Error("brokerd cannot verify the audit log", "error", err)
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errAuditUnreadable)
	}
	if r.FirstBadLine == 0 {
		return brokerapi.Response{OK: true, AuditVerify: &brokerapi.AuditVerify{OK: true}}
	}
	slog.Warn("the audit chain does not verify", "line", r.FirstBadLine, "reason", r.FirstBadReason)
	return brokerapi.Response{OK: true, AuditVerify: &brokerapi.AuditVerify{FirstBadLine: r.FirstBadLine, Reason: brokerapi.AuditChainBroken}}
}
