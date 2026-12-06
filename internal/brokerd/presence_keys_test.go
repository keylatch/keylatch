package brokerd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
)

func pemOf(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestPresenceKeyParsing(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := ParsePresenceKey(pemOf(t, &ec.PublicKey)); err != nil {
		t.Fatal(err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	for name, in := range map[string][]byte{
		"not pem":     []byte("nope"),
		"p384":        pemOf(t, &p384.PublicKey),
		"rsa1024":     pemOf(t, &small.PublicKey),
		"wrong block": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}),
		"bad der":     pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2}}),
	} {
		if _, err := ParsePresenceKey(in); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestDirKeysEnrollAndLookup(t *testing.T) {
	d := DirKeys{Dir: t.TempDir() + "/presence"}
	if _, err := d.PresenceKey(501); !errors.Is(err, ErrNoPresenceKey) {
		t.Fatalf("unenrolled = %v", err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := d.Enroll(501, []byte("junk")); err == nil {
		t.Fatal("a malformed key was enrolled")
	}
	if err := d.Enroll(501, pemOf(t, &k.PublicKey)); err != nil {
		t.Fatal(err)
	}
	got, err := d.PresenceKey(501)
	if err != nil || !got.(*ecdsa.PublicKey).Equal(&k.PublicKey) {
		t.Fatalf("lookup = %v, %v", got, err)
	}
	if _, err := d.PresenceKey(502); !errors.Is(err, ErrNoPresenceKey) {
		t.Fatalf("another user = %v", err)
	}
}
