package gatewayctl_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/gatewayctl"
	"github.com/keylatch/keylatch/internal/paths"
)

func serviceWithRecord(t *testing.T, record func(context.Context, audit.Event) error) (*gatewayctl.Service, string) {
	t.Helper()
	lookup := isolatedEnv(t, nil)
	svc := gatewayctl.New(gatewayctl.Options{
		Env:        lookup,
		Store:      connectedStore(t, "openrouter"),
		SigningKey: fixedKey(t),
		Approve:    (&approver{}).approve,
		Record:     record,
	})
	return svc, paths.GatewayTokens(lookup)
}

func TestAnIssueEventThatCannotBeWrittenRevokesTheToken(t *testing.T) {
	svc, _ := serviceWithRecord(t, func(_ context.Context, ev audit.Event) error {
		if ev.Action == audit.ActionTokenIssue {
			return errors.New("disk full")
		}
		return nil
	})
	if _, err := svc.Issue(context.Background(), validRequest()); !errors.Is(err, gatewayctl.ErrAuditUnavailable) {
		t.Fatalf("Issue error = %v, want ErrAuditUnavailable", err)
	}
	if toks, _ := svc.Tokens(); len(toks) != 0 {
		t.Errorf("a token without an audit trail must be revoked: %v", toks)
	}
}

func TestAnUnrevocableTokenIsNamedWhenTheAuditWriteFails(t *testing.T) {
	var store string
	svc, store := serviceWithRecord(t, func(_ context.Context, ev audit.Event) error {
		if ev.Action != audit.ActionTokenIssue {
			return nil
		}
		// Make the revoke that follows fail by removing the store it writes to.
		if err := os.RemoveAll(store); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(store, []byte("not a directory"), 0o600); err != nil {
			t.Error(err)
		}
		return errors.New("disk full")
	})
	_, err := svc.Issue(context.Background(), validRequest())
	if !errors.Is(err, gatewayctl.ErrAuditUnavailable) {
		t.Fatalf("Issue error = %v, want ErrAuditUnavailable", err)
	}
	if !strings.Contains(err.Error(), "could not be revoked") {
		t.Errorf("the error must tell the person the token is still live: %v", err)
	}
}

func TestSigningKeyFailuresStopIssueAndRevoke(t *testing.T) {
	failing := gatewayctl.New(gatewayctl.Options{
		Env:        isolatedEnv(t, nil),
		Store:      connectedStore(t, "openrouter"),
		SigningKey: func(bool) ([]byte, error) { return nil, errors.New("vault locked") },
		Approve:    (&approver{}).approve,
	})
	if _, err := failing.Issue(context.Background(), validRequest()); err == nil || !strings.Contains(err.Error(), "vault locked") {
		t.Errorf("Issue error = %v, want the key failure", err)
	}
	if err := failing.Revoke(context.Background(), "any"); err == nil || !strings.Contains(err.Error(), "vault locked") {
		t.Errorf("Revoke error = %v, want the key failure", err)
	}
}
