package token

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func mintLimited(t *testing.T, repos ...string) (string, string) {
	t.Helper()
	j, _, store := mintOne(t, TokenSpec{
		Capabilities: []string{MintRepositoryCapability},
		Repositories: repos,
		TTL:          time.Hour,
		RenewUntil:   time.Now().Add(24 * time.Hour),
		Caller:       "human",
	})
	return j, store
}

func TestRepositoryLimitIsCarriedThroughVerify(t *testing.T) {
	j, store := mintLimited(t, "octo/tools", "octo/app", "octo/app")
	got, err := Verify(j, nil, authorityKey(), store)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Repositories) != 2 || got.Repositories[0] != "octo/app" || got.Repositories[1] != "octo/tools" {
		t.Fatalf("repositories = %v", got.Repositories)
	}
}

// A limited token holds the one capability that applies the limit and no
// other, whatever a route asks for, including through wildcards.
func TestLimitedTokenHoldsNoOtherCapability(t *testing.T) {
	j, store := mintLimited(t, "octo/app")
	got, err := Verify(j, nil, authorityKey(), store)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"github.mint", "github.proxy", "github.*", "openrouter.chat"} {
		if HasCapability(got, c) {
			t.Errorf("limited token has %q", c)
		}
	}
	if !HasCapability(got, MintRepositoryCapability) {
		t.Error("limited token lacks its capability")
	}
}

func TestLimitedTokenHasOnlyItsCapability(t *testing.T) {
	spec := func(caps []string, repos ...string) TokenSpec {
		return TokenSpec{Actor: "a", Capabilities: caps, Repositories: repos, StorePath: filepath.Join(t.TempDir(), "t.json"), SigningKey: authorityKey()}
	}
	for name, s := range map[string]TokenSpec{
		"limit with an unlimited capability":  spec([]string{"github.mint"}, "octo/app"),
		"limit beside another capability":     spec([]string{MintRepositoryCapability, "github.mint"}, "octo/app"),
		"limited capability without a limit":  spec([]string{MintRepositoryCapability}),
		"limit with no capability":            spec(nil, "octo/app"),
		"a repository that is not owner/name": spec([]string{MintRepositoryCapability}, "octo"),
		"an empty repository name":            spec([]string{MintRepositoryCapability}, "octo/"),
		"white space in a repository":         spec([]string{MintRepositoryCapability}, "octo/a b"),
		"too many repositories":               spec([]string{MintRepositoryCapability}, manyRepos(MaxRepositories+1)...),
	} {
		if _, _, err := Mint(s); !errors.Is(err, ErrRepositoryLimit) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func manyRepos(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "octo/r" + string(rune('a'+i))
	}
	return out
}

// A token signed with the key but with the capability and no limit, or the
// limit and an ordinary capability, is refused rather than read as unlimited.
func TestVerifyRefusesMismatchedClaims(t *testing.T) {
	for name, claims := range map[string]gatewayClaims{
		"capability without a limit": {Caps: []string{MintRepositoryCapability}},
		"limit without capability":   {Caps: []string{"github.mint"}, Repos: []string{"octo/app"}},
	} {
		store := filepath.Join(t.TempDir(), "t.json")
		now := time.Now()
		claims.Actor = "a"
		claims.RegisteredClaims = jwt.RegisteredClaims{ID: "11111111-1111-4111-8111-111111111111", IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))}
		signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(authorityKey())
		if err != nil {
			t.Fatal(err)
		}
		rec := Token{ID: claims.ID, Accessor: "x", Actor: "a", Capabilities: claims.Caps, Repositories: claims.Repos, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := persistToken(store, rec, authorityKey()); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(signed, nil, authorityKey(), store); !errors.Is(err, ErrRepositoryLimit) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// The record repeats the limit under its MAC. Removing or changing it is
// refused, even when the editor reseals the record, because the signed claim
// is the authority.
func TestEditedStoreCannotDropOrChangeTheLimit(t *testing.T) {
	for name, edit := range map[string]func(*Token){
		"dropped":         func(r *Token) { r.Repositories = nil },
		"changed":         func(r *Token) { r.Repositories = []string{"octo/other"} },
		"widened":         func(r *Token) { r.Repositories = []string{"octo/app", "octo/other"} },
		"capability free": func(r *Token) { r.Repositories = nil; r.Capabilities = []string{"github.mint"} },
	} {
		for _, reseal := range []bool{false, true} {
			j, store := mintLimited(t, "octo/app")
			recs, err := readTokens(store)
			if err != nil {
				t.Fatal(err)
			}
			edit(&recs[0])
			if reseal {
				sealRecord(authorityKey(), &recs[0])
			}
			if err := writeTokens(store, recs); err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(j, nil, authorityKey(), store); !errors.Is(err, ErrStoreTampered) {
				t.Errorf("%s (resealed=%v): err = %v", name, reseal, err)
			}
		}
	}
}

// Renewing a token by using it keeps the signed limit; there is nothing in
// the sliding path that could widen it.
func TestSlidingKeepsTheLimit(t *testing.T) {
	j, _, store := mintOne(t, TokenSpec{
		Capabilities: []string{MintRepositoryCapability}, Repositories: []string{"octo/app"},
		TTL: 2 * time.Second, RenewUntil: time.Now().Add(time.Hour), Caller: "human",
	})
	time.Sleep(1200 * time.Millisecond)
	got, err := Verify(j, nil, authorityKey(), store)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Repositories) != 1 || got.Repositories[0] != "octo/app" || !got.ExpiresAt.After(time.Now().Add(1500*time.Millisecond)) {
		t.Fatalf("repositories = %v expires = %v", got.Repositories, got.ExpiresAt)
	}
}

// A release without repository limits asks for "github.mint" and compares
// capabilities exactly, so it refuses a limited token. Its record MAC also
// cannot match: it does not know the repositories field.
func TestLimitedTokenNeverMatchesTheCapabilityOlderReleasesCheck(t *testing.T) {
	j, store := mintLimited(t, "octo/app")
	got, err := Verify(j, nil, authorityKey(), store)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Capabilities {
		if c == "github.mint" || c == "github.proxy" {
			t.Fatalf("limited token carries %q", c)
		}
	}
}

func TestApprovalMethodIsSignedAndSealed(t *testing.T) {
	for method, platform := range map[string]bool{"tty+polkit": true, "tty+touchid": true, "tty": false, "": false} {
		j, _, store := mintOne(t, TokenSpec{
			Capabilities: []string{MintRepositoryCapability}, Repositories: []string{"octo/app"},
			Caller: "human", Approval: method,
		})
		got, err := Verify(j, nil, authorityKey(), store)
		if err != nil {
			t.Fatal(err)
		}
		if got.Approval != method || got.PlatformApproved() != platform {
			t.Errorf("%q: approval %q platform %v", method, got.Approval, got.PlatformApproved())
		}
		// Upgrading a terminal approval in the store, even resealed, is refused.
		recs, _ := readTokens(store)
		recs[0].Approval = "tty+polkit"
		sealRecord(authorityKey(), &recs[0])
		if err := writeTokens(store, recs); err != nil {
			t.Fatal(err)
		}
		_, err = Verify(j, nil, authorityKey(), store)
		if method != "tty+polkit" && !errors.Is(err, ErrStoreTampered) {
			t.Errorf("%q: edited approval err = %v", method, err)
		}
	}
}

func mintProxyLimited(t *testing.T, repos ...string) (string, string) {
	t.Helper()
	j, _, store := mintOne(t, TokenSpec{
		Capabilities: []string{ProxyRepositoryCapability},
		Repositories: repos,
		TTL:          time.Hour,
		RenewUntil:   time.Now().Add(24 * time.Hour),
		Caller:       "human",
	})
	return j, store
}

// A VM's token and a sandbox's token each hold their own capability and the
// other's, and every other, is refused for them.
func TestProxyRepositoryTokenHoldsOnlyItsOwnCapability(t *testing.T) {
	j, store := mintProxyLimited(t, "octo/app")
	got, err := Verify(j, nil, authorityKey(), store)
	if err != nil {
		t.Fatal(err)
	}
	for cap, want := range map[string]bool{
		ProxyRepositoryCapability: true, MintRepositoryCapability: false, "github.proxy": false,
		"github.mint": false, "github.*": false, "*": false,
	} {
		if HasCapability(got, cap) != want {
			t.Errorf("HasCapability(%q) = %v", cap, !want)
		}
	}
	sj, sstore := mintLimited(t, "octo/app")
	sgot, err := Verify(sj, nil, authorityKey(), sstore)
	if err != nil {
		t.Fatal(err)
	}
	if HasCapability(sgot, ProxyRepositoryCapability) || !HasCapability(sgot, MintRepositoryCapability) {
		t.Fatal("a sandbox's token must not be a VM's")
	}
}

func TestRepositoryLimitShapes(t *testing.T) {
	for name, tc := range map[string]struct {
		caps, repos []string
		ok          bool
	}{
		"proxy limited":       {[]string{ProxyRepositoryCapability}, []string{"o/a"}, true},
		"mint limited":        {[]string{MintRepositoryCapability}, []string{"o/a"}, true},
		"both":                {[]string{ProxyRepositoryCapability, MintRepositoryCapability}, []string{"o/a"}, false},
		"proxy with another":  {[]string{ProxyRepositoryCapability, "github.proxy"}, []string{"o/a"}, false},
		"proxy without limit": {[]string{ProxyRepositoryCapability}, nil, false},
		"limit without cap":   {[]string{"github.proxy"}, []string{"o/a"}, false},
		"neither":             {[]string{"github.proxy"}, nil, true},
	} {
		if err := checkRepositoryLimit(tc.caps, tc.repos); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
