package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/broker"
)

type cdFakeBroker struct {
	grants    []*broker.Grant
	listErr   error
	dryRun    *broker.DryRunResult
	dryRunErr error
	revokeErr map[string]error
	revoked   []string
}

func (f *cdFakeBroker) ListGrants() ([]*broker.Grant, error) { return f.grants, f.listErr }
func (f *cdFakeBroker) DryRunExchange(_, _ string) (*broker.DryRunResult, error) {
	return f.dryRun, f.dryRunErr
}
func (f *cdFakeBroker) Revoke(id string) error {
	if err := f.revokeErr[id]; err != nil {
		return err
	}
	f.revoked = append(f.revoked, id)
	return nil
}
func (f *cdFakeBroker) RevokeAll(string) (int, error) { return 0, errors.New("unused") }

func cdUseBroker(t *testing.T, f *cdFakeBroker) {
	t.Helper()
	prev := brokerHandleFactory
	brokerHandleFactory = func() broker.BrokerHandle { return f }
	t.Cleanup(func() { brokerHandleFactory = prev })
}

var errCdOutOfProcess = fmt.Errorf("wrapped: %w", broker.ErrBrokerOutOfProcess)

func TestBrokerRevoke_TextAndGlobalJSON(t *testing.T) {
	f := &cdFakeBroker{}
	cdUseBroker(t, f)
	r := cdExec(t, newBrokerRevokeCmd(), nil, "tok-1")
	if r.e != nil || strings.TrimSpace(r.out) != "Revoked token tok-1." {
		t.Fatalf("err=%v out=%q", r.e, r.out)
	}
	r = cdExec(t, cdWithJSONRoot(newBrokerRevokeCmd()), nil, "--json", "revoke", "tok-2")
	var got brokerRevokeOutput
	if err := json.Unmarshal([]byte(r.out), &got); err != nil || got.TokenID != "tok-2" || got.Status != "revoked" {
		t.Fatalf("json: %v %q", err, r.out)
	}
	if strings.Join(f.revoked, ",") != "tok-1,tok-2" {
		t.Fatalf("revoked %v", f.revoked)
	}
}

func TestBrokerRevokeAll_EmptyAndRaces(t *testing.T) {
	cdUseBroker(t, &cdFakeBroker{})
	r := cdExec(t, newBrokerRevokeCmd(), nil, "--all", "--yes")
	if r.e != nil || strings.TrimSpace(r.out) != "No active tokens to revoke." {
		t.Fatalf("empty text: err=%v out=%q", r.e, r.out)
	}
	r = cdExec(t, newBrokerRevokeCmd(), nil, "--all", "--json")
	var empty brokerRevokeAllOutput
	if err := json.Unmarshal([]byte(r.out), &empty); err != nil || empty.RevokedCount != 0 || empty.TokenIDs == nil {
		t.Fatalf("empty json: %v %q", err, r.out)
	}

	gone := fmt.Errorf("x: %w", broker.ErrTokenNotFound)
	f := &cdFakeBroker{
		grants:    []*broker.Grant{{ScopedTokenID: "a"}, {ScopedTokenID: "b"}},
		revokeErr: map[string]error{"a": gone},
	}
	cdUseBroker(t, f)
	r = cdExec(t, newBrokerRevokeCmd(), nil, "--all", "--yes")
	if r.e != nil || strings.TrimSpace(r.out) != "Revoked 1 token(s). (1 already expired, skipped)" {
		t.Fatalf("race text: err=%v out=%q", r.e, r.out)
	}

	f2 := &cdFakeBroker{grants: []*broker.Grant{{ScopedTokenID: "a"}}, revokeErr: map[string]error{"a": gone}}
	cdUseBroker(t, f2)
	r = cdExec(t, newBrokerRevokeCmd(), nil, "--all", "--json")
	var all brokerRevokeAllOutput
	if err := json.Unmarshal([]byte(r.out), &all); err != nil || all.RevokedCount != 0 || all.TokenIDs == nil {
		t.Fatalf("all-raced json must report an empty list: %v %q", err, r.out)
	}
}
