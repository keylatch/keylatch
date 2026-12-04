package budget

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// DeriveActorHashKey derives a domain-separated sub-key from a signing key
// for actor hashing, so denial receipts are never HMAC'd under the raw JWT
// signing key (key-reuse hygiene).
func DeriveActorHashKey(signingKey []byte) []byte {
	h := hmac.New(sha256.New, signingKey)
	h.Write([]byte("keylatch-actor-hmac-v1"))
	return h.Sum(nil)
}

// HashActor returns a truncated HMAC-SHA256 hex digest of actor under key,
// from DeriveActorHashKey, so receipts are keyed per deployment.
func HashActor(key []byte, actor string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(actor))
	return hex.EncodeToString(h.Sum(nil)[:16])
}
