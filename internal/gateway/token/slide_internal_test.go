package token

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/keylatch/keylatch/internal/callerkind"
)

func slideFixture(t *testing.T) (key []byte, store string, tok *Token, claims *gatewayClaims, ttl time.Duration) {
	t.Helper()
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	store = filepath.Join(t.TempDir(), "gateway-tokens.json")
	ttl = time.Hour
	_, tok, err := Mint(TokenSpec{
		Actor: "devbox", Capabilities: []string{"github.proxy"}, TTL: ttl, Caller: callerkind.Service,
		SigningKey: key, StorePath: store, RenewUntil: time.Now().Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	claims = &gatewayClaims{RenewUntil: tok.RenewUntil.Unix()}
	claims.IssuedAt = jwt.NewNumericDate(tok.ExpiresAt.Add(-ttl))
	claims.ExpiresAt = jwt.NewNumericDate(tok.ExpiresAt)
	return key, store, tok, claims, ttl
}

// A record revoked after it was read is not slid, and the caller is told.
func TestSlide_RevokedUnderTheLockIsReported(t *testing.T) {
	key, store, tok, claims, ttl := slideFixture(t)
	if err := Revoke(tok.ID, store, key); err != nil {
		t.Fatal(err)
	}
	stale := *tok
	if err := slide(&stale, claims, key, store, stale.ExpiresAt.Add(-ttl/4)); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("slide of a revoked record = %v, want ErrTokenRevoked", err)
	}
	recs, _ := readTokens(store)
	if !recs[0].Revoked || !recs[0].ExpiresAt.Equal(tok.ExpiresAt) {
		t.Fatalf("a revoked record must stay as it was: %+v", recs[0])
	}
}

// A slide computed from a stale read never moves the stored expiry backwards.
func TestSlide_NeverMovesExpiryBackwards(t *testing.T) {
	key, store, tok, claims, ttl := slideFixture(t)
	stale := *tok
	// Another request slid the stored record far ahead after this one read it.
	ahead := tok.ExpiresAt.Add(10 * time.Hour)
	recs, _ := readTokens(store)
	recs[0].ExpiresAt = ahead
	sealRecord(key, &recs[0])
	if err := writeTokens(store, recs); err != nil {
		t.Fatal(err)
	}
	if err := slide(&stale, claims, key, store, stale.ExpiresAt.Add(-ttl/4)); err != nil {
		t.Fatal(err)
	}
	after, _ := readTokens(store)
	if !after[0].ExpiresAt.Equal(ahead) {
		t.Fatalf("stored expiry moved from %v to %v", ahead, after[0].ExpiresAt)
	}
}
