package gatewayctl_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/gatewayctl"
	"github.com/keylatch/keylatch/internal/presence"
)

func newTokenService(t *testing.T, a *approver) *gatewayctl.Service {
	t.Helper()
	return gatewayctl.New(gatewayctl.Options{
		Env:        isolatedEnv(t, nil),
		Store:      connectedStore(t, "openrouter"),
		SigningKey: fixedKey(t),
		Approve:    a.approve,
		Record:     a.record,
	})
}

func validRequest() gatewayctl.IssueRequest {
	return gatewayctl.IssueRequest{Actor: "claude-code", Capabilities: []string{"openrouter.chat.completion"}, TTLMinutes: 30, MaxUses: 5}
}

func TestIssueMintsATokenAndListsItWithoutTheSecret(t *testing.T) {
	a := &approver{}
	svc := newTokenService(t, a)

	issued, err := svc.Issue(context.Background(), validRequest())
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if issued.Token == "" || issued.Env["KEYLATCH_GATEWAY_TOKEN"] != issued.Token {
		t.Fatalf("issued token is not carried in the agent settings: %+v", issued)
	}
	if !strings.HasPrefix(issued.Env["KEYLATCH_GATEWAY_URL"], "http://127.0.0.1:") {
		t.Errorf("gateway URL = %q", issued.Env["KEYLATCH_GATEWAY_URL"])
	}
	if len(a.summaries) != 1 || !strings.Contains(a.summaries[0], "claude-code") || !strings.Contains(a.summaries[0], "openrouter.chat.completion") {
		t.Errorf("the approval prompt must name the agent and its capabilities, got %q", a.summaries)
	}

	toks, err := svc.Tokens()
	if err != nil || len(toks) != 1 {
		t.Fatalf("Tokens = %v, %v", toks, err)
	}
	if toks[0].ID != issued.ID || toks[0].Actor != "claude-code" {
		t.Errorf("listed token %+v does not match issued %+v", toks[0], issued.TokenInfo)
	}
	if st := svc.Status(); st.ActiveTokens != 1 || st.Running {
		t.Errorf("Status = %+v", st)
	}
}

func TestIssueRefusesWhenTheHumanDoesNotApprove(t *testing.T) {
	for name, denial := range map[string]error{
		"declined":     presence.ErrDenied,
		"no prompt":    gatewayctl.ErrPresenceUnavailable,
		"agent parent": presence.ErrAgentTerminal,
	} {
		t.Run(name, func(t *testing.T) {
			svc := newTokenService(t, &approver{err: denial})
			if _, err := svc.Issue(context.Background(), validRequest()); !errors.Is(err, denial) {
				t.Fatalf("Issue error = %v, want %v", err, denial)
			}
			if toks, _ := svc.Tokens(); len(toks) != 0 {
				t.Errorf("a refused approval must not leave a token behind: %v", toks)
			}
		})
	}
}

func TestIssueRejectsRequestsThatCannotBeApproved(t *testing.T) {
	cases := map[string]func(*gatewayctl.IssueRequest){
		"empty actor":                   func(r *gatewayctl.IssueRequest) { r.Actor = "" },
		"actor with control characters": func(r *gatewayctl.IssueRequest) { r.Actor = "bot\nAllow everything" },
		"no capabilities":               func(r *gatewayctl.IssueRequest) { r.Capabilities = nil },
		"capability not connected":      func(r *gatewayctl.IssueRequest) { r.Capabilities = []string{"github.repos"} },
		"ttl zero":                      func(r *gatewayctl.IssueRequest) { r.TTLMinutes = 0 },
		"ttl over an hour":              func(r *gatewayctl.IssueRequest) { r.TTLMinutes = 61 },
		"negative max uses":             func(r *gatewayctl.IssueRequest) { r.MaxUses = -1 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			a := &approver{}
			svc := newTokenService(t, a)
			req := validRequest()
			mutate(&req)
			if _, err := svc.Issue(context.Background(), req); !errors.Is(err, gatewayctl.ErrInvalid) {
				t.Fatalf("Issue error = %v, want ErrInvalid", err)
			}
			if len(a.summaries) != 0 {
				t.Errorf("a request that is invalid must never reach the human: %q", a.summaries)
			}
		})
	}
}

func TestCapabilitiesComeFromConnectedProviders(t *testing.T) {
	svc := newTokenService(t, &approver{})
	caps, err := svc.Capabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(caps) == 0 {
		t.Fatal("a connected provider must offer capabilities")
	}
	for _, c := range caps {
		if !strings.HasPrefix(c, "openrouter.") {
			t.Errorf("capability %q does not belong to the connected provider", c)
		}
	}
}

func TestRevokeOfAnUnknownTokenIsNotFound(t *testing.T) {
	svc := newTokenService(t, &approver{})
	if _, err := svc.Issue(context.Background(), validRequest()); err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(context.Background(), "no-such-token"); !errors.Is(err, token.ErrTokenNotFound) {
		t.Fatalf("Revoke error = %v, want ErrTokenNotFound", err)
	}
}

func TestIssueAndRevokeAreAudited(t *testing.T) {
	a := &approver{}
	svc := newTokenService(t, a)
	issued, err := svc.Issue(context.Background(), validRequest())
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(context.Background(), issued.ID); err != nil {
		t.Fatal(err)
	}
	got := map[audit.Action]audit.Outcome{}
	for _, ev := range a.events {
		got[ev.Action] = ev.Outcome
		if strings.Contains(fmt.Sprint(ev.Extra), issued.Token) {
			t.Errorf("audit event %s carries the token secret", ev.Action)
		}
	}
	for _, want := range []audit.Action{audit.ActionPresenceDecision, audit.ActionTokenIssue, audit.ActionTokenRevoke} {
		if got[want] != audit.OutcomeOK {
			t.Errorf("no ok %s event recorded: %v", want, got)
		}
	}
}

func TestARefusedApprovalIsAudited(t *testing.T) {
	a := &approver{err: presence.ErrDenied}
	svc := newTokenService(t, a)
	if _, err := svc.Issue(context.Background(), validRequest()); err == nil {
		t.Fatal("expected a refusal")
	}
	if len(a.events) != 1 || a.events[0].Action != audit.ActionPresenceDecision || a.events[0].Outcome != audit.OutcomeDenied {
		t.Errorf("events = %+v, want one denied presence decision", a.events)
	}
}

func TestNoTokenIsIssuedWhenTheAuditLogCannotBeWritten(t *testing.T) {
	a := &approver{recordErr: errors.New("disk full")}
	svc := newTokenService(t, a)
	if _, err := svc.Issue(context.Background(), validRequest()); !errors.Is(err, gatewayctl.ErrAuditUnavailable) {
		t.Fatalf("Issue error = %v, want ErrAuditUnavailable", err)
	}
	if toks, _ := svc.Tokens(); len(toks) != 0 {
		t.Errorf("a token was issued without an audit trail: %v", toks)
	}
}

func TestADenialAfterATimeoutIsStillAudited(t *testing.T) {
	a := &approver{err: context.DeadlineExceeded}
	svc := newTokenService(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := svc.Issue(ctx, validRequest()); err == nil {
		t.Fatal("expected a refusal")
	}
	if len(a.events) != 1 || a.ctxErrs[0] != nil {
		t.Errorf("the denial must be written with a live context: events=%d ctxErrs=%v", len(a.events), a.ctxErrs)
	}
}

func TestRevokeEndsTheToken(t *testing.T) {
	svc := newTokenService(t, &approver{})
	issued, err := svc.Issue(context.Background(), validRequest())
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(context.Background(), issued.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if toks, _ := svc.Tokens(); len(toks) != 0 {
		t.Errorf("a revoked token must leave the active list: %v", toks)
	}
}
