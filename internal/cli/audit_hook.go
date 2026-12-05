package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/runner"
)

// SecurityBlockEvent carries audit metadata for a blocked LLM-session attempt.
type SecurityBlockEvent struct {
	Command string   // argv[0] of the blocked command
	Signals []string // from llmcontext.Reasons()
	Time    time.Time
}

// SecurityBlockHook is called by GuardLLMSession on every block. It records a
// value-free security.block event; a block never depends on the audit log
// being writable, so failures to record are dropped.
var SecurityBlockHook func(ctx context.Context, e SecurityBlockEvent) = recordSecurityBlock

func recordSecurityBlock(ctx context.Context, e SecurityBlockEvent) {
	recordEvent(ctx, audit.Event{
		Timestamp: e.Time,
		Action:    audit.ActionSecurityBlock,
		Outcome:   audit.OutcomeDenied,
		Extra: map[string]any{
			"command":     e.Command,
			"signals":     e.Signals,
			"caller_kind": "agent",
		},
	})
}

// recordEvent writes ev to the audit log for an action that has already
// happened or been refused. A log that cannot be opened loses the event; it
// never undoes the action or turns a refusal into something else.
func recordEvent(ctx context.Context, ev audit.Event) {
	logRecordLoss(string(ev.Action), writeLocalEvent(ctx, ev))
}

// logRecordLoss reports an event that could not be written for something that
// was refused or has already happened.
func logRecordLoss(what string, err error) {
	if err != nil {
		slog.Error("keylatch could not record an event in the audit log", "event", what, "error", err)
	}
}

// localAuditRequired reports whether this process's own audit log is the
// record of the changes it makes. With the system broker, stored secrets,
// connections and policy are changed inside the broker, which records them in
// its own log and refuses when that log cannot record; the user then has no
// local keyring, and a local log is written only when one can be opened.
func localAuditRequired() bool {
	return !brokerStoreActive(llmcontext.DefaultLookup)
}

// requireAuditReady refuses a change before it is made while the audit log
// cannot record it. With the system broker the broker's own log decides.
func requireAuditReady(command string) error {
	if !localAuditRequired() {
		return nil
	}
	l, cleanup, err := openAuditLoggerFn()
	if err != nil {
		slog.Error("keylatch refused a change: the audit log cannot be opened", "command", command, "error", err)
		return NewSecurityBlock("%s: the audit log is not available, so nothing was changed. Keylatch does not change policy, connections or configuration without an audit trail.", command)
	}
	defer cleanup()
	if err := l.Ready(); err != nil {
		slog.Error("keylatch refused a change: the audit log is not ready", "command", command, "error", err)
		return NewSecurityBlock("%s: the audit log is not available, so nothing was changed. Keylatch does not change policy, connections or configuration without an audit trail.", command)
	}
	return nil
}

// unrecordedChange is the failure of a command whose change was made but whose
// audit event could not be written. what names the change, for example "the
// policy was changed".
func unrecordedChange(what string, err error) error {
	slog.Error("keylatch made a change that the audit log could not record", "change", what, "error", err)
	return &CLIError{Class: "OperationFailed", Code: exitcode.OperationFailed, Message: fmt.Sprintf("keylatch: %s, but the audit log could not record it. Check the audit log before you rely on it.", what)}
}

// recordEventStrict writes ev and reports why it could not, for an action that
// must not happen unless its event is on record. With the system broker the
// broker has already recorded the change, so a local event that cannot be
// written is only logged.
func recordEventStrict(ctx context.Context, ev audit.Event) error {
	err := writeLocalEvent(ctx, ev)
	if err != nil && !localAuditRequired() {
		logRecordLoss(string(ev.Action), err)
		return nil
	}
	return err
}

func writeLocalEvent(ctx context.Context, ev audit.Event) error {
	l, cleanup, err := openAuditLoggerFn()
	if err != nil {
		return err
	}
	defer cleanup()
	return l.Log(ctx, ev)
}

// recordPresenceDecision writes the outcome of one human-presence check.
func recordPresenceDecision(ctx context.Context, action presence.Action, proof presence.Proof, err error) error {
	ev := audit.Event{
		Action:  audit.ActionPresenceDecision,
		Outcome: audit.OutcomeOK,
		Extra: map[string]any{
			"operation":   string(action),
			"method":      proof.Method,
			"result":      "approved",
			"digest":      proof.Digest,
			"caller_kind": callerKindOfProcess(),
		},
	}
	if err != nil {
		ev.Outcome = audit.OutcomeDenied
		ev.Extra["result"] = presenceResult(err)
		ev.Extra["reason"] = err.Error()
	}
	return recordEventStrict(ctx, ev)
}

func presenceResult(err error) string {
	switch {
	case errors.Is(err, presence.ErrNoTTY):
		return "no_terminal"
	case errors.Is(err, presence.ErrAgentTerminal):
		return "agent_terminal"
	case errors.Is(err, presence.ErrDenied):
		return "denied"
	}
	return "error"
}

// recordPolicyChange writes the event for an edit to policy or grants.
// connection is empty when the change is not about one connection; reason
// carries why a refused change was refused.
func recordPolicyChange(ctx context.Context, outcome audit.Outcome, change, connection, digest, reason string) error {
	extra := map[string]any{
		"change":      change,
		"caller_kind": callerKindOfProcess(),
	}
	for k, v := range map[string]string{"connection": connection, "digest": digest, "reason": reason} {
		if v != "" {
			extra[k] = v
		}
	}
	return recordEventStrict(ctx, audit.Event{Action: audit.ActionPolicyChange, Outcome: outcome, Extra: extra})
}

// recordGuardBlock writes the event for a command a guard refused before it
// ran. command is the verb, never its arguments.
func recordGuardBlock(ctx context.Context, command, rule, reason string) {
	recordEvent(ctx, audit.Event{
		Action:  audit.ActionGuardBlock,
		Outcome: audit.OutcomeDenied,
		Extra: map[string]any{
			"command":     command,
			"rule":        rule,
			"caller_kind": callerKindOfProcess(),
			"reason":      reason,
		},
	})
}

// recordSet writes the event for one secret field written and reports why it
// could not; path is a vault path or its shorthand, and only the connection and
// field names are kept.
func recordSet(ctx context.Context, l *audit.Logger, path, backend string, err error) error {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '.' })
	connection, field := path, ""
	if n := len(parts); n >= 2 {
		connection, field = parts[n-2], parts[n-1]
	}
	extra := map[string]any{
		"connection":  connection,
		"field":       field,
		"backend":     backend,
		"caller_kind": callerKindOfProcess(),
	}
	outcome := audit.OutcomeOK
	if err != nil {
		outcome = audit.OutcomeError
		extra["reason"] = "write failed"
	}
	return l.Log(ctx, audit.Event{Action: audit.ActionSet, Outcome: outcome, Extra: extra})
}

// recordConnect writes the event for a connection create or update.
func recordConnect(ctx context.Context, connection, backend string, err error) error {
	extra := map[string]any{
		"connection":  connection,
		"backend":     backend,
		"caller_kind": callerKindOfProcess(),
	}
	outcome := audit.OutcomeOK
	if err != nil {
		outcome = audit.OutcomeError
		extra["reason"] = "connect failed"
	}
	return recordEventStrict(ctx, audit.Event{Action: audit.ActionConnect, Outcome: outcome, Extra: extra})
}

// recordCall writes the single audit event for one `keylatch run --action` and
// reports why it could not.
func recordCall(ctx context.Context, l *audit.Logger, connection, action string, kind callerkind.Kind, res *runner.ActionResult, callErr error) error {
	outcome, status := audit.OutcomeOK, 0
	if res != nil {
		status = res.StatusCode
	}
	if callErr != nil || status < 200 || status >= 300 {
		outcome = audit.OutcomeError
	}
	return l.Log(ctx, audit.Event{
		Action:  audit.ActionCall,
		Outcome: outcome,
		Extra: map[string]any{
			"connection":  connection,
			"action":      action,
			"caller_kind": string(kind),
			"status":      status,
		},
	})
}

// recordCallDenied writes the single audit event for a call policy refused. The
// call is refused whether or not the refusal could be recorded, so a failure is
// logged.
func recordCallDenied(ctx context.Context, l *audit.Logger, connection, action string, kind callerkind.Kind, reason string) {
	if err := l.Log(ctx, audit.Event{
		Action:  audit.ActionCall,
		Outcome: audit.OutcomeDenied,
		Extra: map[string]any{
			"connection":  connection,
			"action":      action,
			"caller_kind": string(kind),
			"reason":      reason,
		},
	}); err != nil {
		slog.Error("keylatch could not record a refused call in the audit log", "error", err)
	}
}

// OpenAuditEmitter opens the audit log for a long-running process. The cleanup
// function closes the log and zeroes its key.
func OpenAuditEmitter() (audit.Emitter, func(), error) {
	l, cleanup, err := OpenAuditLogger()
	if err != nil {
		return nil, nil, err
	}
	return audit.AsEmitter(l), cleanup, nil
}
