package token_test

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/gateway/token"
)

func mintRenewable(t *testing.T, key []byte, store string, ttl, window time.Duration) (string, *token.Token) {
	t.Helper()
	jwt, tok, err := token.Mint(token.TokenSpec{
		Actor: "devbox", Capabilities: []string{"github.mint", "github.proxy"}, TTL: ttl,
		Caller: callerkind.Service, Parent: "root-id", SigningKey: key, StorePath: store,
		RenewUntil: time.Now().Add(window),
	})
	if err != nil {
		t.Fatal(err)
	}
	return jwt, tok
}

func TestRenew_SuccessorCarriesTheSameClaims(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	old, oldTok := mintRenewable(t, key, store, 30*time.Minute, 720*time.Hour)

	next, nextTok, err := token.Renew(old, key, store, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if nextTok.ID == oldTok.ID || next == old {
		t.Fatal("a new token")
	}
	v, err := token.Verify(next, nil, key, store)
	if err != nil {
		t.Fatal(err)
	}
	if v.Actor != "devbox" || !slices.Equal(v.Capabilities, []string{"github.mint", "github.proxy"}) ||
		v.CallerKind != callerkind.Service || v.Parent != "root-id" {
		t.Fatalf("claims changed: %+v", v)
	}
	if !v.RenewUntil.Equal(*oldTok.RenewUntil) {
		t.Fatalf("the deadline is carried unchanged: %v vs %v", v.RenewUntil, oldTok.RenewUntil)
	}
	if got := v.ExpiresAt.Sub(v.IssuedAt); got != 30*time.Minute {
		t.Fatalf("the successor lives as long as its predecessor: %v", got)
	}
	if nextTok.RenewedFrom != oldTok.ID {
		t.Fatalf("linked: %q", nextTok.RenewedFrom)
	}
	if _, err := token.Verify(old, nil, key, store); err != nil {
		t.Fatalf("the old token works during the overlap: %v", err)
	}
	if _, _, err := token.Renew(old, key, store, time.Minute); !errors.Is(err, token.ErrAlreadyRenewed) {
		t.Fatalf("a token renews once: %v", err)
	}
	if _, _, err := token.Renew(next, key, store, time.Minute); err != nil {
		t.Fatalf("the successor renews: %v", err)
	}
}

func TestRenew_OverlapEnds(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	old, _ := mintRenewable(t, key, store, time.Hour, time.Hour*24)
	if _, _, err := token.Renew(old, key, store, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := token.Verify(old, nil, key, store); !errors.Is(err, token.ErrTokenRevoked) {
		t.Fatalf("overlap 0 revokes at once: %v", err)
	}

	old2, _ := mintRenewable(t, key, store, time.Hour, time.Hour*24)
	if _, _, err := token.Renew(old2, key, store, 30*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if _, err := token.Verify(old2, nil, key, store); !errors.Is(err, token.ErrTokenRevoked) {
		t.Fatalf("revoked when the overlap ends: %v", err)
	}
	toks, _ := token.List(token.ListOpts{}, store)
	for _, tk := range toks {
		if tk.RenewedTo != "" {
			t.Fatalf("a token past its overlap is not listed as active: %+v", tk)
		}
	}
}

func TestRenew_ExpiryIsCutAtTheDeadline(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	old, tok := mintRenewable(t, key, store, time.Hour, 30*time.Minute)
	if !tok.ExpiresAt.Equal(*tok.RenewUntil) {
		t.Fatalf("even the first token stops at renew_until: %v vs %v", tok.ExpiresAt, tok.RenewUntil)
	}
	_, next, err := token.Renew(old, key, store, 0)
	if err != nil {
		t.Fatal(err)
	}
	if next.ExpiresAt.After(*tok.RenewUntil) {
		t.Fatalf("renewal never extends past the deadline: %v > %v", next.ExpiresAt, tok.RenewUntil)
	}
}

func TestRenew_Refusals(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)

	plain, _ := mintFor(t, key, store, "plain")
	if _, _, err := token.Renew(plain, key, store, 0); !errors.Is(err, token.ErrNotRenewable) {
		t.Fatalf("a token not created renewable: %v", err)
	}
	if _, _, err := token.Mint(token.TokenSpec{Actor: "x", MaxUses: 3, SigningKey: key, StorePath: store, RenewUntil: time.Now().Add(time.Hour)}); !errors.Is(err, token.ErrNotRenewable) {
		t.Fatalf("a use limit cannot be renewable: %v", err)
	}
	if _, _, err := token.Mint(token.TokenSpec{Actor: "x", SigningKey: key, StorePath: store, RenewUntil: time.Now().Add(token.MaxRenewWindow + time.Hour)}); err == nil {
		t.Fatal("the window is bounded")
	}

	revoked, rtok := mintRenewable(t, key, store, time.Hour, time.Hour*24)
	if err := token.Revoke(rtok.ID, store, key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := token.Renew(revoked, key, store, 0); !errors.Is(err, token.ErrTokenRevoked) {
		t.Fatalf("a revoked token cannot renew: %v", err)
	}

	other, _ := mintRenewable(t, key, store, time.Hour, time.Hour*24)
	if _, _, err := token.Renew(other, testSigningKey(t), store, 0); err == nil {
		t.Fatal("a token signed with another key")
	}
}

func TestRenew_TamperedRecordCannotRenew(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	old, _ := mintRenewable(t, key, store, time.Hour, time.Hour*24)
	data, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(data, &recs); err != nil {
		t.Fatal(err)
	}
	recs[0]["revoked"] = false
	recs[0]["capabilities"] = []string{"*"}
	data, _ = json.Marshal(recs)
	if err := os.WriteFile(store, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := token.Renew(old, key, store, 0); !errors.Is(err, token.ErrStoreTampered) {
		t.Fatalf("an edited record is refused: %v", err)
	}
}

func TestRevoke_EndsTheWholeRenewalChain(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	old, oldTok := mintRenewable(t, key, store, time.Hour, time.Hour*24)
	next, _, err := token.Renew(old, key, store, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := token.Revoke(oldTok.ID, store, key); err != nil {
		t.Fatal(err)
	}
	if _, err := token.Verify(next, nil, key, store); !errors.Is(err, token.ErrTokenRevoked) {
		t.Fatalf("revoking a leaked token ends its successor: %v", err)
	}

	old2, _ := mintRenewable(t, key, store, time.Hour, time.Hour*24)
	_, nextTok2, err := token.Renew(old2, key, store, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := token.Revoke(nextTok2.ID, store, key); err != nil {
		t.Fatal(err)
	}
	if _, err := token.Verify(old2, nil, key, store); !errors.Is(err, token.ErrTokenRevoked) {
		t.Fatalf("revoking the current token ends a predecessor in its overlap: %v", err)
	}
}

func TestFind_ActorSkipsAPredecessorInItsOverlap(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	old, _ := mintRenewable(t, key, store, time.Hour, time.Hour*24)
	_, next, err := token.Renew(old, key, store, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	got, err := token.Find("devbox", store)
	if err != nil || len(got) != 1 || got[0].ID != next.ID {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestExpiryOf(t *testing.T) {
	key, store := testSigningKey(t), testStorePath(t)
	jwt, tok := mintFor(t, key, store, "x")
	exp, err := token.ExpiryOf(jwt)
	if err != nil || !exp.Equal(tok.ExpiresAt.Truncate(time.Second)) {
		t.Fatalf("got %v, %v (want %v)", exp, err, tok.ExpiresAt)
	}
	if _, err := token.ExpiryOf("nope"); err == nil {
		t.Fatal("not a token")
	}
}
