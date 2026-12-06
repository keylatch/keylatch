package cli

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// With the broker installed, --expires-at is recorded in the broker, one
// presence-approved request per field it holds, naming the date; a field it
// does not hold is skipped without a prompt.
func TestExpiryIsRecordedInTheBroker(t *testing.T) {
	_, b := brokerStoreFixture(t)
	at := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	b.answer = func(req brokerapi.Request) brokerapi.Response {
		if req.Op == brokerapi.OpSecretList {
			return brokerapi.Response{OK: true, Entries: []brokerapi.Entry{{Path: "default/ai/openai/api_key", Version: 1}}}
		}
		return brokerapi.Response{OK: true}
	}
	if err := setBrokerExpiry(llmcontext.DefaultLookup, []string{"default/ai/openai/api_key", "default/ai/openai/org"}, at); err != nil {
		t.Fatal(err)
	}
	var sent []brokerapi.Request
	for _, r := range b.requests {
		if r.Op == brokerapi.OpSecretExpiry {
			sent = append(sent, r)
		}
		if r.Op == brokerapi.OpPresenceBegin && r.Target.Path != "default/ai/openai/api_key" {
			t.Fatalf("a prompt for a field the broker does not hold: %+v", r.Target)
		}
	}
	if len(sent) != 1 || sent[0].Path != "default/ai/openai/api_key" || sent[0].ExpiresAt == nil || !sent[0].ExpiresAt.Equal(at) || sent[0].Proof == "" {
		t.Fatalf("expiry requests = %+v", sent)
	}

	b.answer = func(req brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{OK: true, Entries: []brokerapi.Entry{}}
	}
	if err := setBrokerExpiry(llmcontext.DefaultLookup, []string{"default/ai/openai/api_key"}, at); err == nil {
		t.Fatal("an expiry for a connection the broker holds nothing of succeeded")
	}
}

// connection list shows the expiry the broker reports on a connection's
// record.
func TestConnectionListShowsTheBrokersExpiry(t *testing.T) {
	_, b := brokerStoreFixture(t)
	at := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	b.answer = func(req brokerapi.Request) brokerapi.Response {
		switch req.Op {
		case brokerapi.OpSecretList:
			return brokerapi.Response{OK: true, Entries: []brokerapi.Entry{{Path: "default/ai/openai/meta", Version: 1}, {Path: "default/ai/openai/api_key", Version: 1}}}
		case brokerapi.OpConnectionMeta:
			return brokerapi.Response{OK: true, Connection: &brokerapi.ConnectionMeta{
				Provider: "openai", Account: "default", Namespace: "default", Runtime: "gateway",
				Fields: []string{"api_key"}, Status: "untested", ExpiresAt: &at,
			}}
		}
		return brokerapi.Response{OK: true}
	}
	cmd := NewRootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"connection", "list", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("connection list: %v\n%s", err, out.String())
	}
	var rows []struct {
		Provider  string `json:"provider"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	for _, r := range rows {
		if r.Provider == "openai" {
			if r.ExpiresAt != at.Format(time.RFC3339) {
				t.Fatalf("openai expires %q, want %s", r.ExpiresAt, at.Format(time.RFC3339))
			}
			return
		}
	}
	t.Fatalf("openai is not listed:\n%s", out.String())
}
