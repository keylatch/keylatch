package gatewayctl_test

import (
	"context"
	"errors"
	"strings"
	"testing"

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

func TestRevokeEndsTheToken(t *testing.T) {
	svc := newTokenService(t, &approver{})
	issued, err := svc.Issue(context.Background(), validRequest())
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(issued.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if toks, _ := svc.Tokens(); len(toks) != 0 {
		t.Errorf("a revoked token must leave the active list: %v", toks)
	}
}
