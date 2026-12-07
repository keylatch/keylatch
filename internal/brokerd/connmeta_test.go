//go:build unix

package brokerd

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/brokerapi"
)

// The connection metadata a user's command line reads through the broker
// carries names only. Whatever is stored at a metadata path, the reply is the
// allowlisted record, and no stored value reaches it.
func TestConnectionMetaNeverCarriesAValue(t *testing.T) {
	h := newHarness(t, nil)
	const (
		value = "sk-live-connection-meta-never-crosses-0123456789"
		path  = "default/ai/openai/meta"
	)
	setSecret(t, h, 1000, "default/ai/openai/api_key", value)
	// A record shaped like the one connection add writes, with a value tucked
	// into keys the record does not have.
	record := `{"provider":"openai","account":"default","namespace":"default","runtime":"gateway",` +
		`"created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z","fields":["api_key"],"status":"untested",` +
		`"local_only":{"api_key":"operation"},"value":"` + value + `","api_key":"` + value + `"}`
	setSecret(t, h, 1000, path, record)

	resp := h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpConnectionMeta, Path: path})
	if !resp.OK || resp.Connection == nil {
		t.Fatalf("connection.meta = %+v", resp)
	}
	m := resp.Connection
	if m.Provider != "openai" || m.Namespace != "default" || m.Runtime != "gateway" || len(m.Fields) != 1 || m.Fields[0] != "api_key" || m.LocalOnly["api_key"] != "operation" {
		t.Fatalf("record = %+v", m)
	}
	wire, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), value) {
		t.Fatalf("a value crossed in the reply: %s", wire)
	}

	// A value stored at a metadata path is refused without being quoted.
	setSecret(t, h, 1000, "default/ai/acme/meta", value)
	if resp := h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpConnectionMeta, Path: "default/ai/acme/meta"}); resp.OK || resp.Code != brokerapi.CodeBadRequest || strings.Contains(resp.Error, value) {
		t.Fatalf("a plain value at a metadata path = %+v", resp)
	}
	// So is a record whose names are not names.
	setSecret(t, h, 1000, "default/ai/beta/meta", `{"provider":"beta","namespace":"default","fields":["`+value+` "]}`)
	if resp := h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpConnectionMeta, Path: "default/ai/beta/meta"}); resp.OK || strings.Contains(resp.Error, value) {
		t.Fatalf("a record with a value for a field name = %+v", resp)
	}

	// Only metadata paths are served: a field path is not a way to a value.
	if resp := h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpConnectionMeta, Path: "default/ai/openai/api_key"}); resp.OK || strings.Contains(resp.Error, value) {
		t.Fatalf("a field path = %+v", resp)
	}
	// The expiry the person approved for a field shows on the connection;
	// an expiry claimed inside the stored record does not.
	at := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	expiry := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretExpiry, Path: "default/ai/openai/api_key", ExpiresAt: &at})
	if resp := h.send(t, 1000, expiry); !resp.OK {
		t.Fatalf("secret.expiry = %+v", resp)
	}
	unproven := brokerapi.Request{Op: brokerapi.OpSecretExpiry, Path: "default/ai/openai/api_key", ExpiresAt: &at}
	if resp := h.send(t, 1000, unproven); resp.OK {
		t.Fatal("an expiry was recorded without presence")
	}
	setSecret(t, h, 1000, "default/ai/claimed/meta", `{"provider":"claimed","namespace":"default","fields":["api_key"],"expires_at":"2001-01-01T00:00:00Z"}`)
	if resp := h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpConnectionMeta, Path: "default/ai/claimed/meta"}); !resp.OK || resp.Connection.ExpiresAt != nil {
		t.Fatalf("a claimed expiry = %+v", resp.Connection)
	}
	resp = h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpConnectionMeta, Path: path})
	if !resp.OK || resp.Connection.ExpiresAt == nil || !resp.Connection.ExpiresAt.Equal(at) {
		t.Fatalf("connection.meta after secret.expiry = %+v", resp.Connection)
	}
	if wire, _ := json.Marshal(resp); strings.Contains(string(wire), value) {
		t.Fatalf("a value crossed in the reply: %s", wire)
	}

	// Another user's partition has no such connection.
	if resp := h.send(t, 1001, brokerapi.Request{Op: brokerapi.OpConnectionMeta, Path: path}); resp.OK || resp.Code != brokerapi.CodeNotFound {
		t.Fatalf("another user = %+v", resp)
	}
}
