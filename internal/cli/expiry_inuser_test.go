package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/vault"
)

// Without the broker, --expires-at on a freshly connected provider records the
// expiry: connection add stored a plain value with no version record, so the
// value is recorded as the first version, unchanged, and the expiry is set
// there. connection list shows it.
func TestConnectionAddRecordsAnExpiryInUser(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	value := caSecret("expiring")
	_, errOut, err := caRun(t, strings.NewReader(value), "connection", "add", "openai", "--non-interactive", "--no-test", "--field", "api_key=@-", "--expires-at", "2027-06-01T00:00:00Z")
	if err != nil {
		t.Fatalf("connection add --expires-at: %v\n%s", err, errOut)
	}
	m, err := vault.GetMeta(context.Background(), "default/ai/openai/api_key", f.cfg, f.env)
	if err != nil || m.ExpiresAt == nil || !m.ExpiresAt.Equal(time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("expiry = %+v, %v", m.ExpiresAt, err)
	}
	got, _, err := newDispatchedStore(f.cfg, f.env).Get(context.Background(), "default/ai/openai/api_key")
	if err != nil || string(got) != value {
		t.Fatal("the stored value changed when the expiry was recorded")
	}
	out, errOut, err := caRun(t, nil, "connection", "list", "--json")
	if err != nil {
		t.Fatalf("connection list: %v\n%s", err, errOut)
	}
	var rows []struct {
		Provider  string `json:"provider"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	for _, r := range rows {
		if r.Provider == "openai" && strings.HasPrefix(r.ExpiresAt, "2027-06-01") {
			return
		}
	}
	t.Fatalf("connection list does not show the expiry:\n%s", out)
}

// A record the broker refuses to read, such as one that is not metadata, is
// that record's failure only: it is not reported as a broker that cannot
// answer, so the other connections still list.
func TestStoreSkipsARefusedMetadataRecord(t *testing.T) {
	st, b := brokerStoreFixture(t)
	b.answer = func(req brokerapi.Request) brokerapi.Response {
		if req.Op == brokerapi.OpSecretList {
			return brokerapi.Response{OK: true, Entries: []brokerapi.Entry{{Path: "default/ai/openai/meta", Version: 1}}}
		}
		return brokerapi.Response{Code: brokerapi.CodeBadRequest, Error: "the record at this path is not connection metadata"}
	}
	_, _, err := st.Get(context.Background(), "default/ai/openai/meta")
	if err == nil || errors.Is(err, backend.ErrUnavailable) || errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("a refused record = %v, want its own failure", err)
	}
}
