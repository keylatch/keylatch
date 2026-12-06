//go:build windows

package brokerd

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestPasswordCheckChecksTheRequestersResolvedAccount(t *testing.T) {
	accounts, err := OpenAccounts(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	const alice, bob = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
	aliceID, _ := accounts.UID(alice)
	_, _ = accounts.UID(bob)
	var seen []byte
	var gotUser, gotDomain string
	p := &PasswordCheck{
		Accounts: accounts,
		Resolve: func(sid string) (string, string, error) {
			if sid != alice {
				return "", "", errors.New("unknown account")
			}
			return "alice", "PC", nil
		},
		Logon: func(user, domain string, password []byte) (string, error) {
			gotUser, gotDomain, seen = user, domain, password
			switch string(password) {
			case "wrong":
				return "", errors.New("logon failure")
			case "bobs":
				return bob, nil
			case "blank":
				return "", errLogonUnavailable
			}
			return alice, nil
		},
	}
	if got, err := p.Account(aliceID); err != nil || got != `PC\alice` {
		t.Fatalf("Account = %q, %v", got, err)
	}
	if err := p.Check(aliceID, []byte("right")); err != nil {
		t.Fatal(err)
	}
	if gotUser != "alice" || gotDomain != "PC" {
		t.Fatalf("logon was asked for %s\\%s", gotDomain, gotUser)
	}
	for _, b := range seen {
		if b != 0 {
			t.Fatal("the password bytes were not cleared after the check")
		}
	}
	if err := p.Check(aliceID, []byte("wrong")); !errors.Is(err, ErrPasswordRefused) {
		t.Fatalf("a wrong password gave %v", err)
	}
	if err := p.Check(aliceID, []byte("bobs")); !errors.Is(err, ErrWrongAccount) {
		t.Fatalf("a token for another account gave %v", err)
	}
	if err := p.Check(aliceID, []byte("blank")); !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("an account that cannot be checked gave %v", err)
	}
	if err := p.Check(4242, []byte("right")); !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("an unknown requester gave %v", err)
	}
}
