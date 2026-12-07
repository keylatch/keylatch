package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/connections"
)

// With the broker installed, a connection's metadata record is read through
// the broker's metadata verb and comes back in the shape connections stores,
// so connection add, list and status work. Field values stay refused.
func TestStoreReadsConnectionMetadataThroughTheBroker(t *testing.T) {
	st, b := brokerStoreFixture(t)
	ctx := context.Background()
	held := []brokerapi.Entry{{Path: "default/ai/openai/meta", Version: 1}, {Path: "default/ai/openai/api_key", Version: 1}}
	b.answer = func(req brokerapi.Request) brokerapi.Response {
		switch req.Op {
		case brokerapi.OpSecretList:
			return brokerapi.Response{OK: true, Entries: held}
		case brokerapi.OpSecretSet, brokerapi.OpPresenceBegin:
			return brokerapi.Response{OK: true}
		case brokerapi.OpConnectionMeta:
		default:
			return brokerapi.Response{Code: brokerapi.CodeBadRequest, Error: "unexpected op"}
		}
		provider := strings.Split(req.Path, "/")[2]
		return brokerapi.Response{OK: true, Connection: &brokerapi.ConnectionMeta{
			Provider: provider, Account: "default", Namespace: "default", Runtime: "gateway",
			Fields: []string{"api_key"}, Status: "untested", LocalOnly: map[string]string{"api_key": "operation"},
		}}
	}
	raw, m, err := st.Get(ctx, "default/ai/openai/meta")
	if err != nil {
		t.Fatal(err)
	}
	var conn connections.Connection
	if err := json.Unmarshal(raw, &conn); err != nil {
		t.Fatal(err)
	}
	if conn.Provider != "openai" || len(conn.Fields) != 1 || conn.Fields[0] != "api_key" || conn.LocalOnly["api_key"] != "operation" || m.Backend != "broker" {
		t.Fatalf("record = %+v, meta = %+v", conn, m)
	}
	if _, _, err := st.Get(ctx, "default/ai/github/meta"); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("a missing connection = %v, want not found", err)
	}
	// The broker listed the user's paths once and was asked only for the
	// record that exists.
	if l, m := countOps(b.requests, brokerapi.OpSecretList), countOps(b.requests, brokerapi.OpConnectionMeta); l != 1 || m != 1 {
		t.Fatalf("%d listings and %d metadata reads, want one of each", l, m)
	}
	// A record this store writes is read back in the same command.
	if err := st.Set(ctx, "default/ai/github/meta", []byte(`{}`), backend.Meta{}); err != nil {
		t.Fatal(err)
	}
	if raw, _, err := st.Get(ctx, "default/ai/github/meta"); err != nil || !strings.Contains(string(raw), `"provider":"github"`) {
		t.Fatalf("a record written in this command = %s, %v", raw, err)
	}
	if _, _, err := st.Get(ctx, "default/ai/openai/api_key"); !errors.Is(err, backend.ErrLocked) {
		t.Fatalf("a field read = %v, want the broker's refusal", err)
	}
	for _, r := range b.requests {
		if r.Path == "default/ai/openai/api_key" {
			t.Fatal("a field read was sent to the broker")
		}
	}
	// A broker that fails, on the metadata read or on the first listing, is an
	// error and never "no such connection".
	down := func(brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{Code: brokerapi.CodeUnavailable, Error: "down"}
	}
	b.answer = down
	if _, _, err := st.Get(ctx, "default/ai/openai/meta"); !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("a failed metadata read = %v, want unavailable", err)
	}
	unlisted, b2 := brokerStoreFixture(t)
	b2.answer = down
	if _, _, err := unlisted.Get(ctx, "default/ai/openai/meta"); !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("a failed listing = %v, want unavailable", err)
	}
	// The failed listing answers the rest of the scan; the broker is not asked
	// again for every provider.
	if _, _, err := unlisted.Get(ctx, "default/ai/github/meta"); !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("the next read after a failed listing = %v", err)
	}
	if n := countOps(b2.requests, brokerapi.OpSecretList); n != 1 {
		t.Fatalf("the broker was listed %d times, want once", n)
	}
}

func countOps(reqs []brokerapi.Request, op brokerapi.Op) int {
	n := 0
	for _, r := range reqs {
		if r.Op == op {
			n++
		}
	}
	return n
}
