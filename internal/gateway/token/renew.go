package token

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/keylatch/keylatch/internal/callerkind"
)

// Renew issues the successor of a renewable token: the same actor,
// capabilities, caller kind, LLM-session flag, parent and renewal deadline,
// with a new id and a lifetime as long as the predecessor's (cut at the
// deadline). Nothing the holder sends can change those, so renewal never
// gains anything new.
//
// The predecessor must verify (signature, not expired, not revoked, record
// intact) and must not have been renewed already: each token renews once, so
// a copy of a token that was renewed cannot fork the chain. It stops working
// overlap after the successor is issued (0 revokes it at once; at most
// MaxRenewOverlap). Both records change under the store lock in one write.
//
// Tokens with a use limit, a command or working-directory binding, a nonce
// or approval claims are not renewable: renewal would reset or drop a limit.
func Renew(jwtStr string, signingKey []byte, storePath string, overlap time.Duration) (string, *Token, error) {
	if len(signingKey) != 32 {
		return "", nil, fmt.Errorf("token: signing key must be 32 bytes")
	}
	if storePath == "" {
		return "", nil, fmt.Errorf("token: renewal needs the token store")
	}
	overlap = min(max(overlap, 0), MaxRenewOverlap)

	claims := &gatewayClaims{}
	parsed, err := jwt.ParseWithClaims(jwtStr, claims, func(_ *jwt.Token) (interface{}, error) {
		return signingKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return "", nil, ErrTokenExpired
		}
		return "", nil, fmt.Errorf("token: invalid: %w", err)
	}
	if !parsed.Valid || claims.IssuedAt == nil || claims.ExpiresAt == nil {
		return "", nil, fmt.Errorf("token: not valid")
	}
	if claims.RenewUntil == 0 || claims.MaxUses > 0 || claims.CommandHash != "" || claims.CWDHash != "" ||
		claims.ApprovalRootHMAC != "" || len(claims.ApprovalRootHMACs) > 0 || claims.ApprovalExpiry != "" {
		return "", nil, ErrNotRenewable
	}
	now := time.Now().UTC()
	renewUntil := time.Unix(claims.RenewUntil, 0).UTC()
	if !now.Before(renewUntil) {
		return "", nil, ErrRenewWindowClosed
	}
	if !now.Before(claims.ExpiresAt.Time) {
		return "", nil, ErrTokenExpired
	}
	ttl := claims.ExpiresAt.Sub(claims.IssuedAt.Time)

	storeMu.Lock()
	defer storeMu.Unlock()
	var (
		signed string
		next   *Token
	)
	err = withStoreLock(storePath, func() error {
		tokens, err := readTokens(storePath)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(tokens, func(t Token) bool { return t.ID == claims.ID })
		if i < 0 {
			return ErrTokenNotFound
		}
		old := &tokens[i]
		if !recordMACValid(signingKey, old) {
			return ErrStoreTampered
		}
		if old.Revoked || (old.RevokeAt != nil && !now.Before(*old.RevokeAt)) {
			return ErrTokenRevoked
		}
		if old.RenewedTo != "" {
			return ErrAlreadyRenewed
		}
		if old.FDNonceHash != "" {
			return ErrNotRenewable
		}
		signed, next, err = issue(TokenSpec{
			Actor:        claims.Actor,
			Capabilities: slices.Clone(claims.Caps),
			TTL:          ttl,
			Parent:       claims.Parent,
			LLMSession:   claims.LLMSession,
			Caller:       callerkind.Kind(claims.CallerKind),
			SigningKey:   signingKey,
			RenewUntil:   renewUntil,
		}, now)
		if err != nil {
			return err
		}
		next.RenewedFrom = old.ID
		sealRecord(signingKey, next)

		old.RenewedTo = next.ID
		if overlap == 0 {
			old.Revoked, old.RevokedAt = true, &now
		} else {
			at := now.Add(overlap)
			old.RevokeAt = &at
		}
		sealRecord(signingKey, old)
		// Superseded records an hour past their expiry are dropped, so a
		// holder renewing from a timer does not grow the store without end.
		// They grant nothing any more; the audit log keeps the history.
		kept := slices.DeleteFunc(tokens, func(t Token) bool {
			return t.RenewedTo != "" && now.After(t.ExpiresAt.Add(time.Hour))
		})
		return writeTokens(storePath, append(kept, *next))
	})
	if err != nil {
		return "", nil, err
	}
	return signed, next, nil
}

// ExpiryOf reads the exp claim of a token WITHOUT checking its signature. It
// is for scheduling a renewal only; nothing may be granted on its answer.
func ExpiryOf(jwtStr string) (time.Time, error) {
	claims := &gatewayClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(jwtStr, claims); err != nil || claims.ExpiresAt == nil {
		return time.Time{}, errors.New("not a gateway token")
	}
	return claims.ExpiresAt.UTC(), nil
}
