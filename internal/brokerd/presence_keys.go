package brokerd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// The public keys of Windows Hello keys. An administrator enrolls the key of an
// account; the broker accepts a Hello signature only against that key, so a
// client that talks to the daemon directly has no key and cannot produce one.

// ErrNoPresenceKey means no presence key is registered for the account.
var ErrNoPresenceKey = errors.New("brokerd: no presence key is registered for this user")

const minRSABits = 2048

// ParsePresenceKey reads a PEM public key (PKIX) and accepts only the key types
// a platform key store produces: ECDSA P-256 and RSA of at least 2048 bits.
func ParsePresenceKey(pemBytes []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("brokerd: the presence key must be a PEM PUBLIC KEY")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("brokerd: presence key: %w", err)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("brokerd: the presence key must be on P-256")
		}
	case *rsa.PublicKey:
		if k.N.BitLen() < minRSABits {
			return nil, fmt.Errorf("brokerd: the presence key must have at least %d bits", minRSABits)
		}
	default:
		return nil, errors.New("brokerd: the presence key must be ECDSA or RSA")
	}
	return pub, nil
}

// DirKeys keeps one public key per user in a directory only an administrator
// can write.
type DirKeys struct {
	Dir string
	// NameOf names the file of a user number. Nil uses the number itself; the
	// Windows broker uses the account SID, which an administrator knows when
	// enrolling and the service maps back from the number.
	NameOf func(uid uint32) (string, bool)
	// CheckOwner fails when path (the directory, or a key file) is not owned by
	// an administrator or the system; nil does not check. The Windows broker sets
	// it, because there a standard user can make a directory of its own under
	// ProgramData.
	CheckOwner func(path string) error
	// ReadKey reads a key file; nil is os.ReadFile. The Windows broker sets one that
	// opens the file without following a link, checks its owner and attributes on
	// that open handle and reads from the same handle.
	ReadKey func(path string) ([]byte, error)
}

var keyFileName = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)

func (d DirKeys) nameOf(uid uint32) (string, bool) {
	if d.NameOf != nil {
		return d.NameOf(uid)
	}
	return uidString(uid), true
}

// PathOf is where the key named name is kept.
func (d DirKeys) PathOf(name string) string { return filepath.Join(d.Dir, name+".pem") }

// Path is where uid's key is kept.
func (d DirKeys) Path(uid uint32) string {
	name, _ := d.nameOf(uid)
	return d.PathOf(name)
}

// PresenceKey returns the registered public key of uid.
func (d DirKeys) PresenceKey(uid uint32) (crypto.PublicKey, error) {
	name, ok := d.nameOf(uid)
	if !ok || !keyFileName.MatchString(name) {
		return nil, ErrNoPresenceKey
	}
	if d.CheckOwner != nil {
		if _, err := os.Lstat(d.Dir); err == nil {
			if err := d.CheckOwner(d.Dir); err != nil {
				return nil, fmt.Errorf("brokerd: a presence key is not used: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			// A directory that cannot be looked at is not trusted.
			return nil, fmt.Errorf("brokerd: a presence key is not used: %w", err)
		}
	}
	read := d.ReadKey
	if read == nil {
		if d.CheckOwner != nil {
			// A directory that is checked but read by path would check one thing and
			// read another: it is not used.
			return nil, errors.New("brokerd: a presence key is not used: the directory is checked but its keys are not read through a checked handle")
		}
		read = os.ReadFile
	}
	b, err := read(d.PathOf(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoPresenceKey
	}
	if err != nil {
		return nil, fmt.Errorf("brokerd: a presence key is not used: %w", err)
	}
	return ParsePresenceKey(b)
}

// Enroll registers pemBytes as uid's presence key. It is called by the
// installer under an administrator, never by the daemon on a client's request:
// a key a client could register would let that client approve itself.
func (d DirKeys) Enroll(uid uint32, pemBytes []byte) error {
	name, ok := d.nameOf(uid)
	if !ok {
		return ErrNoPresenceKey
	}
	return d.EnrollNamed(name, pemBytes)
}

// EnrollNamed registers pemBytes under name.
func (d DirKeys) EnrollNamed(name string, pemBytes []byte) error {
	if !keyFileName.MatchString(name) {
		return fmt.Errorf("brokerd: %q is not a valid key name", name)
	}
	if _, err := ParsePresenceKey(pemBytes); err != nil {
		return err
	}
	if err := os.MkdirAll(d.Dir, 0o755); err != nil { //nolint:gosec // G301: public keys only; the daemon account reads them
		return err
	}
	tmp := d.PathOf(name) + ".new"
	if err := os.WriteFile(tmp, pemBytes, 0o644); err != nil { //nolint:gosec // G306: a public key
		return err
	}
	return os.Rename(tmp, d.PathOf(name))
}
