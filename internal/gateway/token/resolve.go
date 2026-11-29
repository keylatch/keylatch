package token

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// MinAccessorPrefix is the shortest accessor prefix Find accepts: the eight
// characters `gateway token list` prints.
const MinAccessorPrefix = 8

var hexRE = regexp.MustCompile(`^[0-9a-f]+$`)

// Find returns the active (not revoked, not expired) tokens ref names, newest
// first. ref is a token id, a full accessor, an accessor prefix of at least
// MinAccessorPrefix hex characters (a trailing "..." as printed by
// `gateway token list` is ignored), or an actor name. An id or accessor match
// wins over an actor of the same spelling.
func Find(ref, storePath string) ([]Token, error) {
	ref = strings.TrimSuffix(strings.TrimSpace(ref), "...")
	if ref == "" {
		return nil, ErrTokenNotFound
	}
	toks, err := List(ListOpts{}, storePath)
	if err != nil {
		return nil, err
	}
	var byKey, byActor []Token
	lower := strings.ToLower(ref)
	isPrefix := len(lower) >= MinAccessorPrefix && hexRE.MatchString(lower)
	for _, t := range toks {
		switch {
		case t.ID == ref, t.Accessor == lower, isPrefix && strings.HasPrefix(t.Accessor, lower):
			byKey = append(byKey, t)
		case t.Actor == ref && t.RenewedTo == "":
			// A renewed token in its overlap is not counted for its actor:
			// revoking the successor ends it too.
			byActor = append(byActor, t)
		}
	}
	out := byKey
	if len(out) == 0 {
		out = byActor
	}
	if len(out) == 0 {
		return nil, ErrTokenNotFound
	}
	slices.SortStableFunc(out, func(a, b Token) int { return b.IssuedAt.Compare(a.IssuedAt) })
	return out, nil
}

// IDOf returns the id (jti) of a JWT signed with signingKey, whether or not it
// has expired. It proves only that the gateway issued the token, never that
// the token is usable: callers that grant anything must use Verify.
func IDOf(jwtStr string, signingKey []byte) (string, error) {
	if len(signingKey) != 32 {
		return "", fmt.Errorf("token: signing key must be 32 bytes")
	}
	claims := &gatewayClaims{}
	_, err := jwt.ParseWithClaims(strings.TrimSpace(jwtStr), claims, func(_ *jwt.Token) (interface{}, error) {
		return signingKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithoutClaimsValidation())
	if err != nil {
		return "", errors.New("token: not a token issued by this gateway")
	}
	if claims.ID == "" {
		return "", errors.New("token: the token carries no id")
	}
	return claims.ID, nil
}
