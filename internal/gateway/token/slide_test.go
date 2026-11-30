package token_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/gateway/token"
)

func mintRenewable(t *testing.T, key []byte, store string, ttl, window time.Duration) (string, *token.Token) {
	t.Helper()
	jwt, tok, err := token.Mint(token.TokenSpec{
		Actor: "devbox", Capabilities: []string{"github.mint", "github.proxy"}, TTL: ttl,
		Caller: callerkind.Service, SigningKey: key, StorePath: store,
		RenewUntil: time.Now().Add(window),
	})
	if err != nil {
		t.Fatal(err)
	}
	return jwt, tok
}

// A renewable token that is used lives on: its expiry slides to a full
// lifetime from the use, so a token the holder keeps using never lapses.
func TestSlide_UseExtendsARenewableToken(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	jwt, minted := mintRenewable(t, key, store, 2*time.Second, time.Hour)

	first, err := token.Verify(jwt, nil, key, store)
	if err != nil {
		t.Fatal(err)
	}
	if !first.ExpiresAt.Equal(minted.ExpiresAt) {
		t.Fatalf("a fresh token must not slide yet: %v vs %v", first.ExpiresAt, minted.ExpiresAt)
	}

	time.Sleep(1200 * time.Millisecond) // more than half the lifetime is gone
	slid, err := token.Verify(jwt, nil, key, store)
	if err != nil {
		t.Fatal(err)
	}
	if !slid.ExpiresAt.After(minted.ExpiresAt.Add(time.Second)) {
		t.Fatalf("use did not extend the token: %v vs minted %v", slid.ExpiresAt, minted.ExpiresAt)
	}

	// Past the signed expiry of the JWT itself, the slid record keeps it valid.
	time.Sleep(time.Until(minted.ExpiresAt.Add(300 * time.Millisecond)))
	if _, err := token.Verify(jwt, nil, key, store); err != nil {
		t.Fatalf("a token used before it lapsed must still work after its first expiry: %v", err)
	}
}

// The slide stops at the renewal limit the token was created with.
func TestSlide_StopsAtTheRenewalLimit(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	jwt, minted := mintRenewable(t, key, store, 2*time.Second, 3*time.Second)
	limit := minted.RenewUntil

	time.Sleep(1200 * time.Millisecond)
	slid, err := token.Verify(jwt, nil, key, store)
	if err != nil {
		t.Fatal(err)
	}
	if slid.ExpiresAt.After(*limit) {
		t.Fatalf("slid past the limit: %v > %v", slid.ExpiresAt, limit)
	}

	time.Sleep(time.Until(limit.Add(200 * time.Millisecond)))
	if _, err := token.Verify(jwt, nil, key, store); !errors.Is(err, token.ErrTokenExpired) {
		t.Fatalf("after the limit the token expires: %v", err)
	}
}

// A token that was not made renewable lapses at its expiry however it is used.
func TestSlide_NotRenewableLapses(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	jwt, _, err := token.Mint(token.TokenSpec{
		Actor: "a", Capabilities: []string{"github.proxy"}, TTL: time.Second,
		Caller: callerkind.Service, SigningKey: key, StorePath: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	if _, err := token.Verify(jwt, nil, key, store); err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	if _, err := token.Verify(jwt, nil, key, store); !errors.Is(err, token.ErrTokenExpired) {
		t.Fatalf("a token without a renewal limit must lapse: %v", err)
	}
}

// A revoked token is not brought back by use: revoking wins over the slide.
func TestSlide_RevokedTokenStaysRevoked(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	jwt, minted := mintRenewable(t, key, store, 2*time.Second, time.Hour)
	time.Sleep(1200 * time.Millisecond)
	if err := token.Revoke(minted.ID, store, key); err != nil {
		t.Fatal(err)
	}
	if _, err := token.Verify(jwt, nil, key, store); !errors.Is(err, token.ErrTokenRevoked) {
		t.Fatalf("revoked token verified: %v", err)
	}
}

// The signed expiry cannot be edited: a token whose exp claim was moved fails
// its signature, so only the gateway's own record can extend a lifetime.
func TestSlide_ForgedExpiryIsRejected(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	jwt, _ := mintRenewable(t, key, store, time.Second, time.Hour)
	forged := tamperExp(t, jwt)
	time.Sleep(1200 * time.Millisecond)
	if _, err := token.Verify(forged, nil, key, store); err == nil {
		t.Fatal("a token with an edited exp verified")
	}
}

// tamperExp moves the exp claim of a JWT a day ahead without signing it again.
func tamperExp(t *testing.T, jwt string) string {
	t.Helper()
	parts := strings.Split(jwt, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	claims["exp"] = time.Now().Add(24 * time.Hour).Unix()
	raw, _ = json.Marshal(claims)
	parts[1] = base64.RawURLEncoding.EncodeToString(raw)
	return strings.Join(parts, ".")
}
