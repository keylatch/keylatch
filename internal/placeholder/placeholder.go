// Package placeholder delivers a credential to a child process as a worthless
// stand-in. The child holds a placeholder in the variable its tool reads; an
// intercepting proxy owned by the daemon swaps in the real value only in the
// request positions, and only toward the hosts, that the provider template
// binds the credential to. A placeholder seen anywhere else suspends the
// session.
package placeholder

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/registry"
)

const (
	// marker starts the random part of every placeholder.
	marker = "klph_"
	// tokenLen is the length of 128 random bits in unpadded base32.
	tokenLen = 26

	// DefaultRunLease is how long a run's placeholder or adapter session lives
	// without a renewal from the client that holds it.
	DefaultRunLease = 5 * time.Minute

	defaultTTL     = 15 * time.Minute
	maxTTL         = 8 * time.Hour
	defaultMaxUses = 500
	// defaultMaxLifetime is the ceiling of a leased session when none is set.
	defaultMaxLifetime = 7 * 24 * time.Hour
)

// Resolver reads a credential from the backing store. The proxy calls it at
// the moment a request needs the value and never caches the result.
type Resolver interface {
	Resolve(ctx context.Context, connection, field string) ([]byte, error)
}

// Config configures a Manager.
type Config struct {
	Resolver Resolver
	// Audit receives every decision. Sessions are refused without it because
	// an unaudited substitution would break the audit invariant.
	Audit audit.Emitter
	// TTL bounds a session and its placeholders; zero selects fifteen minutes.
	TTL time.Duration
	// Lease, when set, replaces the fixed TTL: a session expires Lease after it
	// opened or was last renewed with Session.Renew, so it lives as long as
	// its run keeps renewing and ends soon after a run that vanished. TTL is
	// ignored.
	Lease time.Duration
	// MaxLifetime is the absolute ceiling of a leased session, however often it
	// is renewed, and the span its CA certificate is valid for; zero selects
	// seven days.
	MaxLifetime time.Duration
	// MaxUses bounds the requests a placeholder may be substituted into; zero
	// selects 500. On a leased session the bound is a budget per renewal window:
	// each successful Session.Renew starts the count again, so a long run is not
	// cut off while its client keeps renewing and a run that stops renewing
	// ends at the lease.
	MaxUses int
	// MaxSubstitutions bounds substituting requests across every session of the Manager; zero leaves the per-placeholder limit.
	MaxSubstitutions int
	Upstream         Upstream
}

var (
	errNoResolver = errors.New("placeholder: no credential resolver is configured")
	errNoAudit    = errors.New("placeholder: no audit log is configured")
	// ErrNoBinding is returned when a template declares no slots to substitute.
	ErrNoBinding = errors.New("placeholder: the connection declares no host bindings")
	// ErrUnknownField is returned when OpenRequest.Fields names a field the template has no slot for.
	ErrUnknownField = errors.New("placeholder: field has no slot in the connection's bindings")
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// newValue returns a fresh placeholder that satisfies the template's shape.
func newValue(shape registry.PlaceholderShape) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("placeholder: random source: %w", err)
	}
	return shape.Wrap(marker + strings.ToLower(b32.EncodeToString(raw[:]))), nil
}

func randomID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("placeholder: random source: %w", err)
	}
	return strings.ToLower(b32.EncodeToString(raw[:])), nil
}

// randomKey returns n random bytes.
func randomKey(n int) ([]byte, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("placeholder: random source: %w", err)
	}
	return raw, nil
}

// NewLeaseKey returns a random 128-bit key, hex encoded, that a client must
// present to renew a session. It is never given to the child.
func NewLeaseKey() (string, error) {
	raw, err := randomKey(16)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// LeaseKeyMatches compares a presented lease key with the session's in
// constant time. An empty key never matches.
func LeaseKeyMatches(have, presented string) bool {
	if have == "" || presented == "" {
		return false
	}
	return hmac.Equal([]byte(have), []byte(presented))
}

// NewAuditKey returns a random key for AuditID.
func NewAuditKey() ([]byte, error) { return randomKey(32) }

// AuditID is the form of a session id that audit events carry: an HMAC of the
// id under a key only the process knows, so the record correlates a session's
// events without holding a handle that addresses the session.
func AuditID(key []byte, id string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// SessionSpan returns how long a new session first lives and the most it may
// ever live: a fixed ttl, or lease renewed up to maxLifetime when lease is set.
// A positive limit caps both.
func SessionSpan(ttl, lease, maxLifetime, limit time.Duration) (initial, lifetime time.Duration) {
	initial, lifetime = ttl, ttl
	if lease > 0 {
		initial, lifetime = lease, maxLifetime
	}
	if limit > 0 {
		initial, lifetime = min(initial, limit), min(lifetime, limit)
	}
	return initial, lifetime
}
