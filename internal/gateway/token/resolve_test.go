package token_test

import (
	"errors"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/gateway/token"
)

func mintFor(t *testing.T, key []byte, store, actor string) (string, *token.Token) {
	t.Helper()
	jwt, tok, err := token.Mint(token.TokenSpec{Actor: actor, TTL: time.Minute, SigningKey: key, StorePath: store})
	if err != nil {
		t.Fatal(err)
	}
	return jwt, tok
}

func TestFind_ByIDAccessorPrefixAndActor(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	_, a := mintFor(t, key, store, "devbox")
	time.Sleep(5 * time.Millisecond)
	_, b := mintFor(t, key, store, "devbox")
	_, other := mintFor(t, key, store, "ci")

	for name, ref := range map[string]string{
		"id": a.ID, "accessor": a.Accessor, "prefix": a.Accessor[:8], "listed prefix": a.Accessor[:8] + "...",
	} {
		got, err := token.Find(ref, store)
		if err != nil || len(got) != 1 || got[0].ID != a.ID {
			t.Fatalf("%s: got %v, %v", name, got, err)
		}
	}
	got, err := token.Find("devbox", store)
	if err != nil || len(got) != 2 {
		t.Fatalf("actor: got %v, %v", got, err)
	}
	if got[0].ID != b.ID {
		t.Fatalf("newest first: got %s, want %s", got[0].ID, b.ID)
	}
	if _, err := token.Find(other.Accessor[:7], store); !errors.Is(err, token.ErrTokenNotFound) {
		t.Fatalf("a 7-character prefix is too short to be an accessor: %v", err)
	}
	if err := token.Revoke(a.ID, store, key); err != nil {
		t.Fatal(err)
	}
	if _, err := token.Find(a.Accessor, store); !errors.Is(err, token.ErrTokenNotFound) {
		t.Fatalf("a revoked token is not found: %v", err)
	}
}

func TestIDOf(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	jwt, tok := mintFor(t, key, store, "devbox")
	id, err := token.IDOf(jwt+"\n", key)
	if err != nil || id != tok.ID {
		t.Fatalf("got %q, %v", id, err)
	}
	if _, err := token.IDOf(jwt, testSigningKey(t)); err == nil {
		t.Fatal("a token signed with another key is refused")
	}
}
