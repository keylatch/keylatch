package brokerstore

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
)

// An expiry is metadata beside the ciphertext: setting it reads no value, it
// is never mixed into the value, and a new value starts without one.
func TestStoreKeepsAnExpiryBesideTheValue(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, newKeys(t), t.TempDir(), "1000")
	if err := s.SetExpiry(ctx, "default/ai/openai/api_key", time.Now()); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("expiry of a missing credential = %v, want not found", err)
	}
	if _, err := s.Put(ctx, "default/ai/openai/api_key", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if at, err := s.ExpiresAt(ctx, "default/ai/openai/api_key"); err != nil || at != nil {
		t.Fatalf("a fresh credential expires at %v, %v; want none", at, err)
	}
	want := time.Date(2027, 3, 1, 12, 0, 0, 0, time.FixedZone("x", 3600))
	if err := s.SetExpiry(ctx, "default/ai/openai/api_key", want); err != nil {
		t.Fatal(err)
	}
	at, err := s.ExpiresAt(ctx, "default/ai/openai/api_key")
	if err != nil || at == nil || !at.Equal(want) || at.Location() != time.UTC {
		t.Fatalf("expiry = %v, %v; want %v in UTC", at, err, want)
	}
	got, _, err := s.Get(ctx, "default/ai/openai/api_key")
	if err != nil || string(got) != "v1" {
		t.Fatalf("value = %q, %v", got, err)
	}
	raw, err := os.ReadFile(s.file("default/ai/openai/api_key"))
	if err != nil || !strings.Contains(string(raw), `"expires_at":"2027-03-01T11:00:00Z"`) {
		t.Fatalf("the record does not carry the expiry in plain metadata: %s, %v", raw, err)
	}
	if _, err := s.Put(ctx, "default/ai/openai/api_key", []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if at, err := s.ExpiresAt(ctx, "default/ai/openai/api_key"); err != nil || at != nil {
		t.Fatalf("a new value kept the old expiry: %v, %v", at, err)
	}
}
