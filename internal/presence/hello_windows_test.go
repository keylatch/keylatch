//go:build windows

package presence

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"
)

func signedHelloAnswer(t *testing.T, key *rsa.PrivateKey, at time.Time, action, summary string) []byte {
	t.Helper()
	nonce := make([]byte, helloNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(HelloMessage(nonce, at.Unix(), action, summary))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	b := append([]byte{helloVersion}, nonce...)
	b = binary.BigEndian.AppendUint64(b, uint64(at.Unix()))
	return append(b, sig...)
}

func TestVerifyHelloBindsTheAnswerToTheOperationAndTheTime(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	good := signedHelloAnswer(t, key, now, "policy.accept", "Accept 2 files")
	if _, err := VerifyHello(&key.PublicKey, good, "policy.accept", "Accept 2 files", now); err != nil {
		t.Fatalf("a valid answer was refused: %v", err)
	}
	if _, err := VerifyHello(&key.PublicKey, good, "policy.accept", "Accept 3 files", now); err == nil {
		t.Fatal("an answer for another summary was accepted")
	}
	if _, err := VerifyHello(&key.PublicKey, good, "gateway.token.create", "Accept 2 files", now); err == nil {
		t.Fatal("an answer for another operation was accepted")
	}
	if _, err := VerifyHello(&key.PublicKey, good, "policy.accept", "Accept 2 files", now.Add(2*HelloMaxAge)); err == nil {
		t.Fatal("a stale answer was accepted")
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := VerifyHello(&other.PublicKey, good, "policy.accept", "Accept 2 files", now); err == nil {
		t.Fatal("an answer signed by another key was accepted")
	}
	if _, err := VerifyHello(&key.PublicKey, good[:10], "policy.accept", "Accept 2 files", now); err == nil {
		t.Fatal("a truncated answer was accepted")
	}
}
