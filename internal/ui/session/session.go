// Package session manages one-time bootstrap tokens and UI session cookies
// for the keylatch UI server.
//
// Security invariants:
// - bootstrap token appears in URL only once (/__bootstrap?b=...),
// then is exchanged for an HttpOnly cookie; the token never appears in any
// subsequent URL.
// - the cookie alone is not enough. Browsers send loopback cookies to every
// port, so any local server on another port receives it. Each request must
// also carry the session proof in the ProofHeader header. The proof is handed
// over only in the bootstrap response and held by the page in sessionStorage,
// which is scoped to the exact origin, port included; it is never put in a
// cookie or a URL.
// - bootstrap HMAC uses crypto/hmac; replayed tokens are rejected.
// - Session state is not persisted to disk; it lives only in memory.
package session

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// cookieName is the HttpOnly session cookie name.
const cookieName = "kl_session"

// ProofHeader is the request header that carries the session proof.
const ProofHeader = "X-Keylatch-Proof"

// tokenLen is the length of a random bootstrap token in bytes.
const tokenLen = 32

// defaultTTL is how long a session remains valid after creation.
const defaultTTL = 8 * time.Hour

// ErrTokenConsumed is returned when ConsumeBootstrap is called more than once.
var ErrTokenConsumed = errors.New("session: bootstrap token already consumed")

// ErrTokenExpired is returned when the session has expired.
var ErrTokenExpired = errors.New("session: session expired")

// ErrInvalidHMAC is returned when the HMAC on the bootstrap token is invalid.
var ErrInvalidHMAC = errors.New("session: invalid HMAC on bootstrap token")

// ErrUnknownSession is returned when ValidateRequest cannot find a matching session.
var ErrUnknownSession = errors.New("session: unknown or expired session cookie")

// ErrMissingProof is returned when a request has the session cookie but not the session proof.
var ErrMissingProof = errors.New("session: the request does not carry the session proof")

// Credentials are what a bootstrap exchange hands to the client: the cookie
// value and the proof the client sends in ProofHeader with every request.
type Credentials struct {
	Cookie string
	Proof  string
}

// Session holds the one-time bootstrap token and tracks its consumed state.
type Session struct {
	mu            sync.Mutex
	id            string
	proof         string
	hmacKey       []byte
	token         string // hex-encoded random bytes
	consumed      bool
	expiresAt     time.Time
	desktopTokens map[[sha256.Size]byte]time.Time
}

// MintBootstrapToken issues an opaque, single-use token for the authenticated desktop IPC caller.
func (s *Session) MintBootstrapToken() (string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !now.Before(s.expiresAt) {
		// Only the authenticated IPC minter can replace an expired session.
		fresh, err := New(s.hmacKey)
		if err != nil {
			return "", time.Time{}, err
		}
		s.id = fresh.id
		s.proof = fresh.proof
		s.token = fresh.token
		s.consumed = true
		s.expiresAt = fresh.expiresAt
		clear(s.desktopTokens)
	}
	for digest, expires := range s.desktopTokens {
		if !now.Before(expires) {
			delete(s.desktopTokens, digest)
		}
	}
	if len(s.desktopTokens) >= 16 {
		return "", time.Time{}, errors.New("session: too many pending bootstrap tokens")
	}
	raw := make([]byte, tokenLen)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, err
	}
	token := hex.EncodeToString(raw)
	clear(raw)
	expires := now.Add(time.Minute)
	if expires.After(s.expiresAt) {
		expires = s.expiresAt
	}
	if s.desktopTokens == nil {
		s.desktopTokens = make(map[[sha256.Size]byte]time.Time)
	}
	s.desktopTokens[sha256.Sum256([]byte(token))] = expires
	return token, expires, nil
}

// ConsumeDesktopBootstrap exchanges a fresh IPC-issued token for the UI session credentials.
func (s *Session) ConsumeDesktopBootstrap(token string) (Credentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	digest := sha256.Sum256([]byte(token))
	expires, ok := s.desktopTokens[digest]
	if !ok {
		return Credentials{}, ErrUnknownSession
	}
	delete(s.desktopTokens, digest)
	now := time.Now()
	if !now.Before(expires) || !now.Before(s.expiresAt) {
		return Credentials{}, ErrTokenExpired
	}
	return Credentials{Cookie: s.id, Proof: s.proof}, nil
}

// New creates a new Session. signingKey must be 32 bytes; it is used both for
// generating the bootstrap HMAC and for validating session cookies.
func New(signingKey []byte) (*Session, error) {
	if len(signingKey) != 32 {
		return nil, fmt.Errorf("session: signing key must be 32 bytes, got %d", len(signingKey))
	}
	rawToken := make([]byte, tokenLen)
	if _, err := rand.Read(rawToken); err != nil {
		return nil, fmt.Errorf("session: generate token: %w", err)
	}
	rawID := make([]byte, 16)
	if _, err := rand.Read(rawID); err != nil {
		return nil, fmt.Errorf("session: generate id: %w", err)
	}
	rawProof := make([]byte, tokenLen)
	if _, err := rand.Read(rawProof); err != nil {
		return nil, fmt.Errorf("session: generate proof: %w", err)
	}
	s := &Session{
		id:        hex.EncodeToString(rawID),
		proof:     hex.EncodeToString(rawProof),
		hmacKey:   signingKey,
		token:     hex.EncodeToString(rawToken),
		consumed:  false,
		expiresAt: time.Now().Add(defaultTTL),
	}
	return s, nil
}

// URL returns the bootstrap URL for the given base address. The token appears
// exactly once — in this URL — and is consumed on first exchange.
// after exchange the token must never appear in any URL again.
func (s *Session) URL(base string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	mac := s.computeMAC(s.token)
	return fmt.Sprintf("%s/__bootstrap?b=%s&mac=%s", base, s.token, mac)
}

// ConsumeBootstrap validates and consumes the bootstrap token. It returns the
// session cookie value to set on the response and the proof to hand to the
// page. Errors if already consumed, expired, or the HMAC is invalid.
func (s *Session) ConsumeBootstrap(token, mac string) (Credentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.consumed {
		return Credentials{}, ErrTokenConsumed
	}
	if time.Now().After(s.expiresAt) {
		return Credentials{}, ErrTokenExpired
	}
	if !hmac.Equal([]byte(mac), []byte(s.computeMAC(token))) {
		return Credentials{}, ErrInvalidHMAC
	}
	if token != s.token {
		return Credentials{}, ErrInvalidHMAC
	}
	s.consumed = true
	return Credentials{Cookie: s.id, Proof: s.proof}, nil
}

// ValidateRequest checks the kl_session cookie and the ProofHeader proof on the
// incoming request against this session, both in constant time. Returns nil on success.
func (s *Session) ValidateRequest(r *http.Request) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if time.Now().After(s.expiresAt) {
		return ErrTokenExpired
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return ErrUnknownSession
	}
	if !hmac.Equal([]byte(cookie.Value), []byte(s.id)) {
		return ErrUnknownSession
	}
	if !hmac.Equal([]byte(r.Header.Get(ProofHeader)), []byte(s.proof)) {
		return ErrMissingProof
	}
	return nil
}

// SetCookie writes the HttpOnly session cookie for the request r answers.
func (s *Session) SetCookie(w http.ResponseWriter, r *http.Request, cookieVal string) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows r.TLS; loopback HTTP cannot hold a Secure cookie
		Name:     cookieName,
		Value:    cookieVal,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		// Plain-HTTP loopback cannot carry a Secure cookie in every webview.
		Secure: r.TLS != nil,
	})
}

// CookieName returns the session cookie name (exported for middleware use).
func CookieName() string { return cookieName }

// computeMAC returns the HMAC-SHA256 of data under the session key, hex-encoded.
// Caller must hold s.mu.
func (s *Session) computeMAC(data string) string {
	mac := hmac.New(sha256.New, s.hmacKey)
	mac.Write([]byte(data))
	return hex.EncodeToString(mac.Sum(nil))
}
