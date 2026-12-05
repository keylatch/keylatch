package token

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func signWithApprovalClaim(t *testing.T, key []byte, id string, legacy legacyApprovalClaims) string {
	t.Helper()
	claims := gatewayClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        id,
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Actor:                "actor",
		Caps:                 []string{"cap"},
		legacyApprovalClaims: legacy,
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func mintPlain(t *testing.T, key []byte, store, parent string) (string, *Token) {
	t.Helper()
	s, tok, err := Mint(TokenSpec{Actor: "actor", Capabilities: []string{"cap"}, TTL: time.Hour, Parent: parent, SigningKey: key, StorePath: store})
	if err != nil {
		t.Fatal(err)
	}
	return s, tok
}

// A token signed with the key that still carries a hardware approval claim
// from an older release is refused, whatever the claim says, so it is never
// honored without the approval it stood for.
func TestVerify_RefusesLegacyApprovalClaims(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	cases := map[string]legacyApprovalClaims{
		"root":          {Root: "deadbeef"},
		"capability":    {Cap: "inject"},
		"max age":       {MaxAge: 300},
		"future expiry": {Expiry: future},
		"past expiry":   {Expiry: past},
		"unparsable":    {Expiry: "not-a-time"},
		"binding":       {Binding: "command"},
		"two person":    {TwoPerson: true},
		"roots":         {Roots: []string{"a", "b"}},
	}
	for name, legacy := range cases {
		t.Run(name, func(t *testing.T) {
			key := make([]byte, 32)
			store := filepath.Join(t.TempDir(), "tokens.json")
			_, tok := mintPlain(t, key, store, "")
			_, err := Verify(signWithApprovalClaim(t, key, tok.ID, legacy), nil, key, store)
			if !errors.Is(err, ErrHardwareApprovalUnsupported) {
				t.Fatalf("expected ErrHardwareApprovalUnsupported, got %v", err)
			}
		})
	}
}

func TestVerify_AcceptsTokenWithoutApprovalClaims(t *testing.T) {
	key := make([]byte, 32)
	store := filepath.Join(t.TempDir(), "tokens.json")
	s, _ := mintPlain(t, key, store, "")
	if _, err := Verify(s, nil, key, store); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestRevoke_CascadesThroughAllLevels(t *testing.T) {
	key := make([]byte, 32)
	store := filepath.Join(t.TempDir(), "tokens.json")

	_, root := mintPlain(t, key, store, "")
	var jwts []string
	parent := root.ID
	for i := 0; i < 3; i++ {
		s, tok := mintPlain(t, key, store, parent)
		jwts = append(jwts, s)
		parent = tok.ID
	}
	if err := Revoke(root.ID, store, key); err != nil {
		t.Fatal(err)
	}
	for i, s := range jwts {
		if _, err := Verify(s, nil, key, store); !errors.Is(err, ErrTokenRevoked) {
			t.Errorf("descendant %d: expected ErrTokenRevoked, got %v", i+1, err)
		}
	}
}
