package brokerd

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path"
	"runtime"
	"slices"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/brokerstore"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/exitcode"
)

// admin serves the broker operations of one partition.
type admin struct {
	s *Server
	p *partition
}

// Handle implements control.Extension.
func (a *admin) Handle(ctx context.Context, conn control.Conn, peer control.Peer, res callerkind.Result, raw []byte) bool {
	if _, ok := brokerapi.OpOf(raw); !ok {
		return false
	}
	var resp brokerapi.Response
	if req, err := brokerapi.Decode(raw); err != nil {
		resp = fail(brokerapi.CodeBadRequest, exitcode.UserError, err)
	} else if clearRaw(raw, req); req.Op == brokerapi.OpApprovalDecide {
		requestCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		// Decisions have no further client frames; disconnects cancel the OS prompt.
		go func() {
			var extra [1]byte
			_, _ = conn.Read(extra[:])
			cancel()
			close(done)
		}()
		resp = a.dispatch(requestCtx, peer, res, req)
		cancel()
		_ = conn.SetReadDeadline(time.Now())
		<-done
	} else {
		resp = a.dispatch(context.WithValue(ctx, connCtxKey{}, conn), peer, res, req)
	}
	b, _ := json.Marshal(resp)
	_, _ = conn.Write(append(b, '\n'))
	return true
}

// clearRaw zeroes a request frame that carried an answer to the presence
// prompt, now that the request is decoded: the frame holds the secret in the
// form it was sent.
func clearRaw(raw []byte, req brokerapi.Request) {
	if len(req.Answer) > 0 {
		clear(raw)
	}
}

func fail(code string, exit int, err error) brokerapi.Response {
	return brokerapi.Response{Code: code, ExitCode: exit, Error: err.Error()}
}

// auditFailure is the answer to a request whose audit record could not be
// written or cannot be written now: the action is not carried out. The client
// is told only that the log is not available; the cause, which can name a path
// or an operating system error, stays in the daemon's log.
func auditFailure(err error) brokerapi.Response {
	slog.Error("brokerd refused a request: the audit log cannot record it", "error", err)
	return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errAuditNotAvailable)
}

var errAuditNotAvailable = errors.New("the audit log is not available")

var errNotUndone = errors.New("the change was made and could not be undone; the audit log could not record it")

// afterUndo answers a request whose outcome could not be recorded, once its
// write has been undone with undone as the result. A write that a later change
// has superseded is left as that change made it; one that could not be undone
// is reported as such, with the path and the kind of error in the daemon log.
func afterUndo(cause error, paths []string, undone error) brokerapi.Response {
	switch {
	case undone == nil:
		return auditFailure(cause)
	case errors.Is(undone, brokerstore.ErrSuperseded):
		slog.Error("brokerd left a secret as a later change made it after its record failed", "paths", paths)
		return auditFailure(cause)
	}
	slog.Error("brokerd could not undo a change after its record failed", "paths", paths, "error_class", fmt.Sprintf("%T", undone), "error", undone, "cause", cause)
	return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errNotUndone)
}

// auditDown is the error a presence check returns when the audit log cannot
// record its decision. It prints a fixed text, is ErrPresenceUnavailable for
// the client's answer and unwraps to the cause, so in-process callers can
// still match audit.ErrUnavailable.
type auditDown struct{ cause error }

func (e *auditDown) Error() string   { return errAuditNotAvailable.Error() }
func (e *auditDown) Unwrap() []error { return []error{ErrPresenceUnavailable, e.cause} }

func newAuditDown(cause error) error {
	slog.Error("brokerd cannot record a presence decision in the audit log", "error", cause)
	return &auditDown{cause: cause}
}

// audited reports whether op writes an audit event, so it is refused before it
// starts while the log cannot record one.
func audited(op brokerapi.Op) bool {
	switch op {
	case brokerapi.OpPresenceBegin, brokerapi.OpApprovalDecide, brokerapi.OpServiceRelease:
		return true
	}
	return brokerapi.Privileged(op)
}

// logAuditLoss reports an event that could not be recorded for something that
// already happened or was refused; the next audited request is refused.
func logAuditLoss(what string, err error) {
	if err != nil {
		slog.Error("brokerd could not record an event in the audit log", "event", what, "error", err)
	}
}

func (a *admin) emit(ctx context.Context, action audit.Action, outcome audit.Outcome, res callerkind.Result, extra map[string]any) error {
	if extra == nil {
		extra = map[string]any{}
	}
	extra["caller_kind"] = string(res.Kind)
	return a.p.audit.Emit(ctx, audit.Event{Action: action, Outcome: outcome, Extra: extra})
}

// dispatch answers one decoded request. A privileged request is served only
// with a proof issued for exactly that request, so a client that skips the
// presence step gets a refusal no matter what it sends.
func (a *admin) dispatch(ctx context.Context, peer control.Peer, res callerkind.Result, req brokerapi.Request) brokerapi.Response {
	if audited(req.Op) {
		if err := audit.Ready(a.s.cfg.Audit); err != nil {
			return auditFailure(err)
		}
	}
	if brokerapi.Privileged(req.Op) {
		resp, ok := a.authorize(ctx, peer, res, req)
		if !ok {
			return resp
		}
		ctx = context.WithValue(ctx, provenKey{}, req.Op)
	}
	switch req.Op {
	case brokerapi.OpApprovalList:
		return a.listApprovals(ctx, peer, res)
	case brokerapi.OpAuditEvents:
		return a.auditEvents(peer, req)
	case brokerapi.OpAuditVerify:
		return a.auditVerify()
	case brokerapi.OpApprovalDecide:
		return a.decideApproval(ctx, peer, res, req)
	case brokerapi.OpStatus:
		return a.status(ctx)
	case brokerapi.OpPresenceBegin:
		current, err := a.p.policy.onDisk()
		if err != nil || current == nil {
			current = map[string][]byte{}
		}
		subject := subjectOf(peer.PID, peer.Start, peer.UID)
		// The PID version is how the macOS prompt helper knows the requester
		// is still the process that asked.
		subject.PIDVersion = peer.PIDVersion
		subject.Exe, subject.Cgroup = peer.Exe, peer.Cgroup
		subject.Answer = req.Answer
		subject.Session = peer.Session
		proof, err := a.s.presence.begin(ctx, subject, res, *req.Target, current)
		if err != nil {
			return presenceFailure(err)
		}
		return brokerapi.Response{OK: true, Proof: &proof}
	case brokerapi.OpSecretSet:
		return a.setSecret(ctx, res, req)
	case brokerapi.OpSecretDelete:
		return a.deleteSecret(ctx, res, req)
	case brokerapi.OpSecretList:
		return a.listSecrets(ctx)
	case brokerapi.OpSecretExpiry:
		return a.setExpiry(ctx, res, req)
	case brokerapi.OpConnectionMeta:
		return a.connectionMeta(ctx, req)
	case brokerapi.OpPolicyCheck:
		st := a.p.policy.Verify()
		return brokerapi.Response{OK: true, Policy: &st}
	case brokerapi.OpPolicyExport:
		b, err := a.p.policy.Export()
		if err != nil {
			return fail(brokerapi.CodeRefused, exitcode.PolicyDeny, err)
		}
		return brokerapi.Response{OK: true, Bundle: &b}
	case brokerapi.OpPolicyAccept:
		return a.changePolicy(ctx, res, req, func() error { return a.p.policy.AcceptBase(req.Files, req.Digest(), req.Base) })
	case brokerapi.OpPolicyImport:
		return a.changePolicy(ctx, res, req, func() error { return a.p.policy.Import(*req.Bundle, req.Digest()) })
	case brokerapi.OpAuditHead:
		if a.s.cfg.AuditHead == nil {
			return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errors.New("the audit head is not available"))
		}
		h := a.s.cfg.AuditHead()
		return brokerapi.Response{OK: true, Head: &brokerapi.AuditHead{Hash: h.Hash, Events: h.Seq}}
	case brokerapi.OpMigrateImport, brokerapi.OpMigrateSources:
		return a.migrateIn(ctx, res, req)
	case brokerapi.OpMigrateExport:
		return a.migrateOut(ctx, res, req)
	case brokerapi.OpRotateKeys:
		return a.rotate(ctx, res, req)
	case brokerapi.OpSessionRegister:
		ticket, l, err := a.s.sessions.RegisterFor(peer, req.Session.ID, req.Session.Cgroup)
		if err != nil {
			return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, err)
		}
		return brokerapi.Response{OK: true, Session: &brokerapi.SessionInfo{ID: req.Session.ID, Ticket: ticket, PID: l.PID, Start: l.Start}}
	case brokerapi.OpSessionEnd:
		if !a.s.sessions.EndBy(peer, req.Session.ID) {
			return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, errors.New("only the launcher that registered the session can end it"))
		}
		return brokerapi.Response{OK: true}
	case brokerapi.OpServiceEnroll:
		return a.enrollService(ctx, res, req)
	case brokerapi.OpServiceRevoke:
		return a.revokeService(ctx, res, req)
	case brokerapi.OpServiceList:
		return a.listServices(ctx)
	case brokerapi.OpServiceRelease:
		return a.s.releaseService(ctx, peer.UID, peer.Cgroup, res, req)
	case brokerapi.OpMachineIssue:
		return a.issueMachine(ctx, res, req)
	case brokerapi.OpMachineRevoke:
		return a.revokeMachine(ctx, res, req)
	case brokerapi.OpMachineList:
		return a.listMachines()
	case brokerapi.OpMachineListen:
		return a.setMachineListen(ctx, res, req)
	case brokerapi.OpSessionVerify:
		l, ok := a.s.sessions.Lookup(req.Ticket, peer.UID)
		if !ok {
			return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, errors.New("the ticket is not valid"))
		}
		return brokerapi.Response{OK: true, Session: &brokerapi.SessionInfo{PID: l.PID, Start: l.Start}}
	}
	return fail(brokerapi.CodeBadRequest, exitcode.UserError, errors.New("unknown operation"))
}

// agentSessionHint tells a user refused as an agent what to do. On macOS a
// process whose lineage to the user's terminal cannot be proven counts as an
// agent while a session is live, so the user's own process can be refused.
func agentSessionHint() string { return agentSessionHintFor(runtime.GOOS) }

func agentSessionHintFor(goos string) string {
	if goos != "darwin" {
		return ""
	}
	return "; while an agent session is live, run human-only commands from the terminal that launched it"
}

func presenceFailure(err error) brokerapi.Response {
	switch {
	case errors.Is(err, ErrAgentPresence):
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, fmt.Errorf("%w%s", err, agentSessionHint()))
	case errors.Is(err, ErrPresenceLocked):
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, err)
	case errors.Is(err, ErrPresenceUnavailable):
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	return fail(brokerapi.CodePresenceRequired, exitcode.SecurityBlock, err)
}

// provenKey marks a context whose request passed authorize.
type provenKey struct{}

// notProven is the check each human-only handler repeats: the request reached
// it only through authorize, with a proof consumed for this very operation. It
// holds even if a new route reaches the handler without going through dispatch.
func notProven(ctx context.Context, op brokerapi.Op) (brokerapi.Response, bool) {
	if got, _ := ctx.Value(provenKey{}).(brokerapi.Op); got != op || op == "" {
		return fail(brokerapi.CodePresenceRequired, exitcode.SecurityBlock, ErrPresenceRequired), true
	}
	return brokerapi.Response{}, false
}

// authorize decides whether a privileged request may proceed, whatever the
// caller was classified as. A caller with evidence against it never may; every
// other caller, Host included, needs a proof for this request.
func (a *admin) authorize(ctx context.Context, peer control.Peer, res callerkind.Result, req brokerapi.Request) (brokerapi.Response, bool) {
	action, _ := req.Describe()
	if !res.MayAskPresence() {
		logAuditLoss("security.block", a.p.audit.Emit(ctx, audit.Event{Action: audit.ActionSecurityBlock, Outcome: audit.OutcomeDenied, Extra: map[string]any{
			"command": string(req.Op), "signals": res.Reasons, "caller_kind": string(res.Kind),
		}}))
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, errors.New("an agent session cannot make privileged requests"+agentSessionHint())), false
	}
	if err := a.s.presence.Require(peer.UID, req); err != nil {
		reason := err.Error()
		logAuditLoss("presence.decision", a.p.audit.Emit(ctx, audit.Event{Action: audit.ActionPresenceDecision, Outcome: audit.OutcomeDenied, Extra: map[string]any{
			"operation": action, "method": a.s.presence.MethodName(), "result": "refused", "digest": req.Digest(), "caller_kind": string(res.Kind), "reason": reason,
		}}))
		resp := presenceFailure(err)
		if errors.Is(err, ErrPresenceRequired) || errors.Is(err, ErrProofInvalid) || errors.Is(err, ErrProofExpired) {
			resp.Code = brokerapi.CodePresenceRequired
		}
		return resp, false
	}
	return brokerapi.Response{}, true
}

func (a *admin) status(ctx context.Context) brokerapi.Response {
	n := 0
	if entries, err := a.p.store.List(ctx, ""); err == nil {
		n = len(entries)
	}
	return brokerapi.Response{OK: true, Status: &brokerapi.Status{
		Version: a.s.cfg.Version, Mode: "broker", UID: a.p.uid, KeyID: a.s.cfg.Keys.KeyID(),
		KeysLocked: a.s.cfg.Keys.Locked(), RotationPending: a.s.cfg.Keys.Pending(),
		Policy: a.p.policy.Verify().State, Secrets: n, Presence: a.s.presence.MethodName(),
	}}
}

// setSecret stores a secret. The intent is recorded before anything is read or
// written, so a log that cannot record refuses it with the store untouched; a
// log that fails after the write has the previous value, version and expiry put
// back, or the secret removed when it is new, unless it was changed again since.
func (a *admin) setSecret(ctx context.Context, res callerkind.Result, req brokerapi.Request) brokerapi.Response {
	if r, bad := notProven(ctx, req.Op); bad {
		return r
	}
	if err := brokerstore.ValidPath(req.Path); err != nil {
		return fail(brokerapi.CodeBadRequest, exitcode.UserError, err)
	}
	if err := a.emit(ctx, audit.ActionSet, audit.OutcomeOK, res, map[string]any{"connection": req.Path, "backend": "broker", "reason": "requested"}); err != nil {
		return auditFailure(err)
	}
	prior, written, err := a.p.store.PutWithPrior(ctx, req.Path, req.Value, nil)
	if err != nil {
		logAuditLoss("set", a.emit(ctx, audit.ActionSet, audit.OutcomeError, res, map[string]any{"connection": req.Path, "backend": "broker", "reason": err.Error()}))
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	defer prior.Wipe()
	if err := a.emit(ctx, audit.ActionSet, audit.OutcomeOK, res, map[string]any{"connection": req.Path, "backend": "broker"}); err != nil {
		return afterUndo(err, []string{req.Path}, a.p.store.Restore(ctx, prior, written))
	}
	return brokerapi.Response{OK: true}
}

func (a *admin) deleteSecret(ctx context.Context, res callerkind.Result, req brokerapi.Request) brokerapi.Response {
	if r, bad := notProven(ctx, req.Op); bad {
		return r
	}
	entries, err := a.p.store.List(ctx, req.Path)
	if err != nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	if !slices.ContainsFunc(entries, func(e backend.Entry) bool { return e.Path == req.Path }) {
		// Nothing to delete: the store says why (a bad path or no such secret).
		if err := a.p.store.Delete(ctx, req.Path); err != nil && !errors.Is(err, backend.ErrNotFound) {
			return fail(brokerapi.CodeBadRequest, exitcode.UserError, err)
		}
		return fail(brokerapi.CodeNotFound, exitcode.Missing, backend.ErrNotFound)
	}
	// The record is written first: a delete that cannot be audited does not
	// happen, as for every other change.
	if err := a.emit(ctx, audit.ActionDelete, audit.OutcomeOK, res, map[string]any{"backend": "broker"}); err != nil {
		return auditFailure(err)
	}
	if err := a.p.store.Delete(ctx, req.Path); err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return fail(brokerapi.CodeNotFound, exitcode.Missing, err)
		}
		return fail(brokerapi.CodeBadRequest, exitcode.UserError, err)
	}
	return brokerapi.Response{OK: true}
}

func (a *admin) listSecrets(ctx context.Context) brokerapi.Response {
	entries, err := a.p.store.List(ctx, "")
	if err != nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	out := make([]brokerapi.Entry, 0, len(entries))
	for _, e := range entries {
		out = append(out, brokerapi.Entry{Path: e.Path, Version: e.Version})
	}
	return brokerapi.Response{OK: true, Entries: out}
}

// connectionMeta answers with one connection's metadata record. The stored
// bytes are decoded into the allowlisted record and wiped; only the decoded
// record is sent, so no value crosses even if one sits at a metadata path.
func (a *admin) connectionMeta(ctx context.Context, req brokerapi.Request) brokerapi.Response {
	raw, _, err := a.p.store.Get(ctx, req.Path)
	defer clear(raw)
	switch {
	case errors.Is(err, backend.ErrNotFound):
		return fail(brokerapi.CodeNotFound, exitcode.Missing, fmt.Errorf("no connection metadata at %s", req.Path))
	case err != nil:
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	m, err := brokerapi.DecodeConnectionMeta(req.Path, raw)
	if err != nil {
		return fail(brokerapi.CodeBadRequest, exitcode.UserError, err)
	}
	// The expiry is the broker's own record of the connection's fields, never
	// what the stored metadata claims.
	m.ExpiresAt = nil
	dir := path.Dir(req.Path)
	for _, field := range m.Fields {
		at, err := a.p.store.ExpiresAt(ctx, dir+"/"+field)
		if errors.Is(err, backend.ErrNotFound) || (err == nil && at == nil) {
			continue
		}
		if err != nil {
			return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, fmt.Errorf("read the expiry of %s: %w", field, err))
		}
		if m.ExpiresAt == nil || at.Before(*m.ExpiresAt) {
			m.ExpiresAt = at
		}
	}
	return brokerapi.Response{OK: true, Connection: &m}
}

// setExpiry records when the credential at a path expires, once the person
// approved exactly that date. The intent is recorded first; a log that fails
// after the write has the previous expiry put back, unless the secret was
// changed again since.
func (a *admin) setExpiry(ctx context.Context, res callerkind.Result, req brokerapi.Request) brokerapi.Response {
	if r, bad := notProven(ctx, req.Op); bad {
		return r
	}
	if _, err := a.p.store.ExpiresAt(ctx, req.Path); err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return fail(brokerapi.CodeNotFound, exitcode.Missing, fmt.Errorf("no secret at %s", req.Path))
		}
		return fail(brokerapi.CodeBadRequest, exitcode.UserError, err)
	}
	if err := a.emit(ctx, audit.ActionSet, audit.OutcomeOK, res, map[string]any{"connection": req.Path, "backend": "broker", "change": "expiry", "reason": "requested"}); err != nil {
		return auditFailure(err)
	}
	before, written, err := a.p.store.SetExpiryWithPrior(ctx, req.Path, *req.ExpiresAt)
	if err != nil {
		logAuditLoss("set", a.emit(ctx, audit.ActionSet, audit.OutcomeError, res, map[string]any{"connection": req.Path, "backend": "broker", "change": "expiry", "reason": err.Error()}))
		if errors.Is(err, backend.ErrNotFound) {
			return fail(brokerapi.CodeNotFound, exitcode.Missing, fmt.Errorf("no secret at %s", req.Path))
		}
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	if err := a.emit(ctx, audit.ActionSet, audit.OutcomeOK, res, map[string]any{"connection": req.Path, "backend": "broker", "change": "expiry"}); err != nil {
		return afterUndo(err, []string{req.Path}, a.p.store.RestoreExpiry(ctx, before, written))
	}
	return brokerapi.Response{OK: true}
}

// changePolicy applies a signed policy change. The intent is recorded first,
// so a log that cannot record refuses the change before anything is written;
// the outcome is recorded after, and a log that fails then has the previous
// policy put back.
func (a *admin) changePolicy(ctx context.Context, res callerkind.Result, req brokerapi.Request, apply func() error) brokerapi.Response {
	if r, bad := notProven(ctx, req.Op); bad {
		return r
	}
	if err := a.emit(ctx, audit.ActionPolicyChange, audit.OutcomeOK, res, map[string]any{"change": string(req.Op), "digest": req.Digest(), "reason": "requested"}); err != nil {
		return auditFailure(err)
	}
	before, err := a.p.policy.snapshot()
	if err != nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	if err := apply(); err != nil {
		logAuditLoss("policy.change", a.emit(ctx, audit.ActionPolicyChange, audit.OutcomeError, res, map[string]any{"change": string(req.Op), "reason": err.Error()}))
		return fail(brokerapi.CodeBadRequest, exitcode.UserError, err)
	}
	if err := a.emit(ctx, audit.ActionPolicyChange, audit.OutcomeOK, res, map[string]any{"change": string(req.Op), "digest": req.Digest()}); err != nil {
		if rerr := a.p.policy.restore(before); rerr != nil {
			slog.Error("brokerd could not put the previous policy back after its record failed", "error", rerr)
		}
		return auditFailure(err)
	}
	st := a.p.policy.Verify()
	return brokerapi.Response{OK: true, Policy: &st}
}

// migrateIn stores the secrets a user's adopt sends and answers with a keyed
// hash of each value read back from the store, so the client can check that
// every secret arrived intact without the daemon ever returning a value.
func (a *admin) migrateIn(ctx context.Context, res callerkind.Result, req brokerapi.Request) brokerapi.Response {
	if r, bad := notProven(ctx, req.Op); bad {
		return r
	}
	for _, it := range req.Items {
		if err := brokerstore.ValidPath(it.Path); err != nil {
			return fail(brokerapi.CodeBadRequest, exitcode.UserError, err)
		}
	}
	action := audit.ActionBrokerAdopt
	extra := map[string]any{"count": len(req.Items), "old_audit_head": req.OldAuditHead}
	if req.Op == brokerapi.OpMigrateSources {
		action = audit.ActionMigrateImport
		extra = map[string]any{"count": len(req.Items), "request_digest": req.Digest()}
	}
	intent := maps.Clone(extra)
	intent["reason"] = "requested"
	if err := a.emit(ctx, action, audit.OutcomeOK, res, intent); err != nil {
		return auditFailure(err)
	}

	// Each secret written is kept with what it replaced, so a failure puts back
	// exactly the ones this request wrote, as they were, and no others. The
	// client shreds its own key material only after an answer that says the
	// broker has everything, so a refusal leaves the source intact.
	type write struct {
		path    string
		prior   brokerstore.Prior
		written brokerstore.Written
	}
	var done []write
	wipe := func() {
		for i := range done {
			done[i].prior.Wipe()
		}
	}
	defer wipe()
	undo := func() error {
		var failed error
		for i := len(done) - 1; i >= 0; i-- {
			if err := a.p.store.Restore(ctx, done[i].prior, done[i].written); err != nil && (failed == nil || errors.Is(failed, brokerstore.ErrSuperseded)) {
				failed = err
			}
		}
		return failed
	}
	paths := func() []string {
		out := make([]string, len(done))
		for i, w := range done {
			out[i] = w.path
		}
		return out
	}
	refused := func(err error) brokerapi.Response {
		if undone := undo(); undone != nil && !errors.Is(undone, brokerstore.ErrSuperseded) {
			return afterUndo(err, paths(), undone)
		}
		logAuditLoss(string(action), a.emit(ctx, action, audit.OutcomeError, res, map[string]any{"count": len(req.Items), "reason": err.Error()}))
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	macs := make(map[string]string, len(req.Items))
	for _, it := range req.Items {
		prior, written, err := a.p.store.PutWithPrior(ctx, it.Path, it.Value, it.ExpiresAt)
		if err != nil {
			return refused(err)
		}
		done = append(done, write{it.Path, prior, written})
	}
	for _, it := range req.Items {
		got, _, err := a.p.store.Get(ctx, it.Path)
		if err != nil {
			return refused(err)
		}
		macs[it.Path] = KeyedHash(req.Nonce, it.Path, got)
		clear(got)
	}
	if err := a.emit(ctx, action, audit.OutcomeOK, res, extra); err != nil {
		return afterUndo(err, paths(), undo())
	}
	wipe()
	return brokerapi.Response{OK: true, MACs: macs}
}

func (a *admin) migrateOut(ctx context.Context, res callerkind.Result, req brokerapi.Request) brokerapi.Response {
	if r, bad := notProven(ctx, req.Op); bad {
		return r
	}
	entries, err := a.p.store.List(ctx, "")
	if err != nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	items := make([]brokerapi.Item, 0, len(entries))
	for _, e := range entries {
		v, _, err := a.p.store.Get(ctx, e.Path)
		if err != nil {
			return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
		}
		expires, err := a.p.store.ExpiresAt(ctx, e.Path)
		if err != nil {
			clear(v)
			for _, it := range items {
				clear(it.Value)
			}
			return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, fmt.Errorf("read the expiry of %s: %w", e.Path, err))
		}
		items = append(items, brokerapi.Item{Path: e.Path, Value: v, ExpiresAt: expires})
	}
	if err := a.emit(ctx, audit.ActionBrokerExport, audit.OutcomeOK, res, map[string]any{"count": len(items)}); err != nil {
		for _, it := range items {
			clear(it.Value)
		}
		return auditFailure(err)
	}
	return brokerapi.Response{OK: true, Items: items}
}

func (a *admin) rotate(ctx context.Context, res callerkind.Result, req brokerapi.Request) brokerapi.Response {
	if r, bad := notProven(ctx, req.Op); bad {
		return r
	}
	old := a.s.cfg.Keys.KeyID()
	if err := a.s.cfg.Keys.Rotate(a.s.rewrapAll); err != nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	extra := map[string]any{"old_kek_type": "bmk:" + old, "new_kek_type": "bmk:" + a.s.cfg.Keys.KeyID()}
	// The keys are already rotated and cannot be put back, so the answer says the
	// record is missing; the next audited request is refused.
	if err := a.emit(ctx, audit.ActionKEKRotate, audit.OutcomeOK, res, extra); err != nil {
		slog.Error("brokerd rotated the keys but could not record it in the audit log", "error", err)
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, errors.New("the keys were rotated, but the audit log is not available to record it"))
	}
	return a.status(ctx)
}

// KeyedHash is the hex HMAC-SHA256 of path and value under nonce. The client
// and the daemon compute it independently over a migrated secret.
func KeyedHash(nonce []byte, path string, value []byte) string {
	m := hmac.New(sha256.New, nonce)
	m.Write([]byte(path))
	m.Write([]byte{0})
	m.Write(value)
	return hex.EncodeToString(m.Sum(nil))
}
