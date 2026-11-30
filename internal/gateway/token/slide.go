package token

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// slidable reports whether a token may have its expiry slid forward on use:
// it was created with a renewal limit and carries nothing a longer life would
// widen (a use limit, a command or working-directory binding, approval claims).
func slidable(c *gatewayClaims) bool {
	return c.RenewUntil > 0 && c.IssuedAt != nil && c.ExpiresAt != nil && c.MaxUses == 0 && c.CommandHash == "" && c.CWDHash == "" &&
		c.ApprovalRootHMAC == "" && len(c.ApprovalRootHMACs) == 0 && c.ApprovalExpiry == ""
}

// slidExpiry is the expiry a renewable token has reached by being used: the
// record's expiry, never past the signed renewal limit. It is zero for a
// token that cannot slide. The record carries a MAC, so only the gateway can
// have moved it.
func slidExpiry(c *gatewayClaims, rec *Token) time.Time {
	if !slidable(c) || rec.FDNonceHash != "" {
		return time.Time{}
	}
	limit := time.Unix(c.RenewUntil, 0).UTC()
	if rec.ExpiresAt.After(limit) {
		return limit
	}
	return rec.ExpiresAt
}

// parseAllowingSlide parses a token whose signed expiry may have passed
// because the gateway slid it. It verifies the signature as of the signed
// expiry, and returns the claims of a token that cannot slide as expired.
func parseAllowingSlide(jwtStr string, signingKey []byte, first *gatewayClaims) (*gatewayClaims, error) {
	if !slidable(first) {
		return nil, ErrTokenExpired
	}
	at := first.ExpiresAt.Add(-time.Second)
	claims := &gatewayClaims{}
	parsed, err := jwt.ParseWithClaims(jwtStr, claims, func(_ *jwt.Token) (interface{}, error) {
		return signingKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithTimeFunc(func() time.Time { return at }))
	if err != nil || !parsed.Valid {
		return nil, ErrTokenExpired
	}
	return claims, nil
}

// slide moves a renewable token's expiry forward on use: to a full lifetime
// from now, never past the renewal limit, and only once less than half the
// lifetime is left so a busy token does not rewrite the store on every call.
// The record changes under the store lock and is sealed again. A failure to
// write leaves the token as it was; the request that was just verified still
// succeeds. The stored expiry never moves back, and a record revoked since it
// was read is reported as ErrTokenRevoked.
func slide(t *Token, c *gatewayClaims, signingKey []byte, storePath string, now time.Time) error {
	if !slidable(c) || t.FDNonceHash != "" {
		return nil
	}
	ttl := c.ExpiresAt.Sub(c.IssuedAt.Time)
	want := now.Add(ttl)
	if limit := time.Unix(c.RenewUntil, 0).UTC(); want.After(limit) {
		want = limit
	}
	if !want.After(t.ExpiresAt) || t.ExpiresAt.Sub(now) > ttl/2 {
		return nil
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	err := withStoreLock(storePath, func() error {
		tokens, err := readTokens(storePath)
		if err != nil {
			return err
		}
		for i := range tokens {
			if tokens[i].ID != t.ID {
				continue
			}
			if !recordMACValid(signingKey, &tokens[i]) || tokens[i].Revoked {
				return ErrTokenRevoked
			}
			if !tokens[i].ExpiresAt.Before(want) {
				return nil
			}
			tokens[i].ExpiresAt = want
			sealRecord(signingKey, &tokens[i])
			return writeTokens(storePath, tokens)
		}
		return ErrTokenNotFound
	})
	if errors.Is(err, ErrTokenRevoked) {
		return err
	}
	if err == nil && t.ExpiresAt.Before(want) {
		t.ExpiresAt = want
	}
	return nil
}
