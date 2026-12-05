package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runapproval"
	"github.com/spf13/cobra"
)

const customProvider = "custom"

type customConnectInput struct {
	Namespace string
	Hosts     []string
	Slots     []string
	Envs      []string
	Prefix    string
	MinLength int
	Fields    map[string][]byte
	// Approve asks a human to accept a creation or a widening; nil asks nobody.
	Approve func(connections.BindingChange) error
	// TestURL, when set, is requested through the placeholder runtime after the
	// binding is saved, and the status must equal Expect.
	TestURL string
	Expect  int
	Probe   probeFunc
}

func callerKind(env llmcontext.Lookup) connections.CallerKind {
	if llmcontext.IsLLMSession(env) {
		return connections.CallerAgent
	}
	return connections.CallerHuman
}

func addCustomConnectFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.String("provider", "", "provider kind; \"custom\" declares the connection's own bindings")
	f.StringArray("host", nil, "custom: host[:port] the secret may be sent to (repeatable)")
	f.StringArray("slot", nil, "custom: request slot, e.g. header:Authorization:Bearer, query:name, basic:user (repeatable)")
	f.StringArray("env", nil, "custom: environment variable the child reads, NAME or field=NAME (repeatable)")
	f.String("placeholder-prefix", "", "custom: placeholder prefix the client library expects")
	f.Int("placeholder-min-length", registry.DefaultCustomMinLength, "custom: placeholder minimum length")
	f.String("test-url", "", "custom: https URL inside the hosts to request through the placeholder proxy once the binding is saved")
	f.Int("expect", http.StatusOK, "custom: status --test-url must return")
}

func connectCustomFromFlags(c *cobra.Command, name string) error {
	ctx := c.Context()
	cfg := loadCLIConfig(c)
	st := newDispatchedStore(cfg, llmcontext.DefaultLookup)
	f := c.Flags()

	// A binding decides which hosts may receive the credential, so it is not
	// written while the audit log cannot record it. With the system broker the
	// binding is stored in the broker, which records the write in its own log
	// and refuses it when that log cannot; a local log is then used only when
	// one can be opened.
	var al *audit.Logger
	if localAuditRequired() {
		l, cleanup, err := requireAuditLogger("connection add --custom")
		if err != nil {
			return err
		}
		defer cleanup()
		if err := l.Ready(); err != nil {
			slog.Error("keylatch refused a binding change: the audit log is not ready", "error", err)
			return NewSecurityBlock("connection add --custom: the audit log is not available, so nothing was changed. Keylatch does not change a binding without an audit trail.")
		}
		al = l
	} else if l, cleanup, err := openAuditLoggerFn(); err == nil {
		defer cleanup()
		al = l
	}

	in := customConnectInput{Fields: map[string][]byte{}, Approve: bindingApproval(ctx, name)}
	in.Namespace, _ = f.GetString("namespace")
	in.Hosts, _ = f.GetStringArray("host")
	in.Slots, _ = f.GetStringArray("slot")
	in.Envs, _ = f.GetStringArray("env")
	in.Prefix, _ = f.GetString("placeholder-prefix")
	in.MinLength, _ = f.GetInt("placeholder-min-length")
	in.TestURL, _ = f.GetString("test-url")
	in.Expect, _ = f.GetInt("expect")

	fieldFlags, _ := f.GetStringArray("field")
	for _, kv := range fieldFlags {
		key, val, ok := strings.Cut(kv, "=")
		if !ok || key == "" {
			return NewUsageError("invalid --field format %q; expected name=value", kv)
		}
		data, err := customFieldValue(c, key, val)
		if err != nil {
			return err
		}
		in.Fields[key] = data
	}
	if stdinField, _ := f.GetString("stdin-field"); stdinField != "" {
		data, err := readFieldFromStdin(c.InOrStdin())
		if err != nil {
			return NewUsageError("reading stdin for field %q: %v", stdinField, err)
		}
		in.Fields[stdinField] = data
	}
	refs, _ := f.GetStringArray("provider-ref")
	if len(refs) > 0 {
		if err := resolveProviderRefs(ctx, refs, in.Fields); err != nil {
			return err
		}
	}

	em := audit.AsEmitter(al)
	return connectCustom(ctx, c.OutOrStdout(), st, name, in, callerKind(llmcontext.DefaultLookup), em)
}

// bindingApproval asks a human, present at a terminal, to approve creating or
// widening a binding. The approval covers the connection and the exact host
// sets before and after; a proof for any other summary is not accepted.
func bindingApproval(ctx context.Context, name string) func(connections.BindingChange) error {
	return func(ch connections.BindingChange) error {
		summary := runapproval.BindingSummary(name, ch.Kind, ch.HostsBefore, ch.HostsAfter)
		proof, err := requirePresence(ctx, presence.ActionBindingChange, "%s", summary)
		if err != nil {
			return err
		}
		if !proof.Covers(presence.ActionBindingChange, summary) {
			return NewSecurityBlock("the approval does not cover this binding change")
		}
		return nil
	}
}

func customFieldValue(c *cobra.Command, key, val string) ([]byte, error) {
	switch {
	case val == "@-":
		return readFieldFromStdin(c.InOrStdin())
	case val == "@prompt":
		if !stdinIsTTY() {
			return nil, NewUsageError("field %q requires a TTY for @prompt; use --field %s=@- to read from stdin", key, key)
		}
		return promptHidden(fmt.Sprintf("Enter %s", key))
	case looksLikeSensitive(val):
		return nil, NewInsecureArgv("field %q contains a sensitive value — use --field %s=@-, @prompt or --provider-ref", key, key)
	}
	return []byte(val), nil
}

func connectCustom(ctx context.Context, out io.Writer, st connections.Store, name string, in customConnectInput, kind connections.CallerKind, em audit.Emitter) error {
	fieldNames, exists, err := connections.CustomFields(ctx, st, in.Namespace, name)
	if err != nil {
		return err
	}
	if !exists {
		for f := range in.Fields {
			fieldNames = append(fieldNames, f)
		}
	}
	b, err := buildCustomBinding(in, fieldNames)
	if err != nil {
		return NewUsageError("%v", err)
	}
	if in.TestURL != "" {
		if kind != connections.CallerHuman {
			return NewSecurityBlock("connect: --test-url sends a request that carries the credential and is human-only")
		}
		if _, err := probeTarget(in.TestURL, b.Hosts); err != nil {
			return NewUsageError("%v", err)
		}
	}

	change, err := connections.SaveCustom(ctx, name, connections.CustomOptions{
		Namespace: in.Namespace,
		Fields:    in.Fields,
		Binding:   b,
		Caller:    kind,
		Approve:   in.Approve,
	}, st)
	var cliErr *CLIError
	switch {
	case errors.As(err, &cliErr):
		// A human who did not approve the exact change: nothing was written.
		logRecordLoss("binding.refused", emitBinding(ctx, em, audit.ActionBindingRefused, audit.OutcomeDenied, name, kind, change, change.Kind))
		return cliErr
	case errors.Is(err, connections.ErrBindingHumanOnly):
		logRecordLoss("binding.refused", emitBinding(ctx, em, audit.ActionBindingRefused, audit.OutcomeDenied, name, kind, change, change.Kind))
		return &CLIError{
			Class: "SecurityBlock",
			Code:  exitcode.SecurityBlock,
			Message: fmt.Sprintf("connect: %s a binding is human-only; run `keylatch connection add %s --provider custom ...` from a terminal outside an agent session",
				map[string]string{connections.ChangeCreated: "creating", connections.ChangeWidened: "widening"}[change.Kind], name),
		}
	case err != nil:
		return &CLIError{Class: "OperationFailed", Code: exitcode.OperationFailed, Message: fmt.Sprintf("connect: %v", err)}
	}

	var recErr error
	switch change.Kind {
	case connections.ChangeCreated:
		recErr = emitBinding(ctx, em, audit.ActionBindingCreated, audit.OutcomeOK, name, kind, change, "")
	case connections.ChangeWidened:
		recErr = emitBinding(ctx, em, audit.ActionBindingWidened, audit.OutcomeOK, name, kind, change, "")
	case connections.ChangeNarrowed:
		recErr = emitBinding(ctx, em, audit.ActionBindingNarrowed, audit.OutcomeOK, name, kind, change, "")
	}
	if recErr != nil {
		if localAuditRequired() {
			return unrecordedChange("the binding was changed", recErr)
		}
		logRecordLoss("binding", recErr)
	}
	fmt.Fprintf(out, "v %s — custom binding %s (hosts: %s)\n", name, change.Kind, strings.Join(change.HostsAfter, ", "))
	if in.TestURL != "" {
		return runProbe(ctx, out, st, em, name, in)
	}
	return nil
}

func buildCustomBinding(in customConnectInput, fields []string) (registry.CustomBinding, error) {
	sole := ""
	if len(fields) == 1 {
		sole = fields[0]
	}
	b := registry.CustomBinding{
		Hosts: in.Hosts,
		Shape: registry.PlaceholderShape{Prefix: in.Prefix, MinLength: in.MinLength},
		Env:   map[string]string{},
	}
	for _, spec := range in.Slots {
		s, err := registry.ParseSlot(spec)
		if err != nil {
			return b, err
		}
		if s.Field == "" {
			s.Field = sole
		}
		if s.Field == "" {
			return b, fmt.Errorf("slot %q: name the secret field as field=%s", spec, spec)
		}
		s.Hosts = in.Hosts
		b.Slots = append(b.Slots, s)
	}
	for _, e := range in.Envs {
		field, name, ok := strings.Cut(e, "=")
		if !ok {
			field, name = sole, e
		}
		if field == "" {
			return b, fmt.Errorf("env %q: name the secret field as field=NAME", e)
		}
		b.Env[field] = name
	}
	return b, nil
}

func emitBinding(ctx context.Context, em audit.Emitter, action audit.Action, outcome audit.Outcome, name string, kind connections.CallerKind, c connections.BindingChange, attempted string) error {
	if em == nil {
		return nil
	}
	extra := map[string]any{
		"connection":   name,
		"caller_kind":  string(kind),
		"hosts_before": c.HostsBefore,
		"hosts_after":  c.HostsAfter,
	}
	if attempted != "" {
		extra["attempted"] = attempted
	}
	return em.Emit(ctx, audit.Event{Action: action, Outcome: outcome, Extra: extra})
}
