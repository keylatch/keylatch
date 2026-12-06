package kek

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

const identitySize = 32

var (
	// ErrNoOSKeyring means no usable OS keyring could hold the vault identity.
	ErrNoOSKeyring = errors.New("kek: no usable OS keyring")

	// ErrIdentityLeft means a new identity item could not be used and could not be removed either; the error says
	// which item to delete by hand.
	ErrIdentityLeft = errors.New("kek: an unused vault identity item is left in the OS keyring")

	// ErrIdentityNotFound means the OS keyring has no item for the account.
	ErrIdentityNotFound = errors.New("kek: vault identity not found in OS keyring")

	accountPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
)

// IdentityStore keeps the file backend's root identity in an OS keyring.
type IdentityStore interface {
	Name() string
	Load(account string) ([]byte, error)
	Store(account string, identity []byte) error
	Delete(account string) error
}

// IdentityLocation reports where the vault identity currently lives.
type IdentityLocation int

const (
	IdentityMissing IdentityLocation = iota
	IdentityInKeyring
	// IdentityInFileAcknowledged is a plaintext identity the user opted into.
	IdentityInFileAcknowledged
	// IdentityInFileUnacknowledged is a plaintext identity from an older
	// install that has not been moved into a keyring or acknowledged.
	IdentityInFileUnacknowledged
)

// VaultIdentity locates the 32-byte root identity the file backend KEK is
// derived from. The identity lives either in an OS keyring, referenced by the
// sidecar at RefPath, or in the plaintext file at Path.
type VaultIdentity struct {
	Path  string
	Store IdentityStore
}

type identityRef struct {
	Store   string `json:"store"`
	Account string `json:"account"`
}

// RefPath is the non-secret sidecar naming the keyring item.
func (v VaultIdentity) RefPath() string { return v.Path + ".keyring" }

// InsecureMarkerPath records the user's opt-in to a plaintext identity file.
func (v VaultIdentity) InsecureMarkerPath() string { return v.Path + ".insecure" }

// Location reports where the identity lives and whether a plaintext copy is
// still on disk.
func (v VaultIdentity) Location() (loc IdentityLocation, plaintextOnDisk bool, err error) {
	refExists, err := regularFileExists(v.RefPath())
	if err != nil {
		return IdentityMissing, false, err
	}
	fileExists, err := regularFileExists(v.Path)
	if err != nil {
		return IdentityMissing, false, err
	}
	switch {
	case refExists:
		return IdentityInKeyring, fileExists, nil
	case fileExists:
		ack, err := regularFileExists(v.InsecureMarkerPath())
		if err != nil {
			return IdentityMissing, true, err
		}
		if ack {
			return IdentityInFileAcknowledged, true, nil
		}
		return IdentityInFileUnacknowledged, true, nil
	}
	return IdentityMissing, false, nil
}

// Provision creates a fresh identity. Without insecure it goes into the OS
// keyring and fails with ErrNoOSKeyring when none is usable; with insecure it
// is written to Path and the opt-in is recorded.
func (v VaultIdentity) Provision(insecure bool) error {
	identity := make([]byte, identitySize)
	if _, err := rand.Read(identity); err != nil {
		return fmt.Errorf("generate identity: %w", err)
	}
	defer zero(identity)

	if insecure {
		if err := writeFileAtomic(v.Path, identity); err != nil {
			return fmt.Errorf("write identity %q: %w", v.Path, err)
		}
		return writeFileAtomic(v.InsecureMarkerPath(), nil)
	}
	return v.storeInKeyring(identity)
}

// Load returns the identity bytes. When a keyring reference exists the
// plaintext file is never consulted, so a stale or planted file cannot
// override the keyring item.
func (v VaultIdentity) Load() ([]byte, error) {
	identity, pending, err := v.load()
	pending.discard()
	return identity, err
}

// load is Load that also returns the pending move of an old-format keyring copy, nil otherwise.
func (v VaultIdentity) load() ([]byte, *pendingMove, error) {
	ref, ok, err := v.readRef()
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		identity, err := readIdentityFile(v.Path)
		return identity, nil, err
	}
	if v.Store == nil || v.Store.Name() != ref.Store {
		return nil, nil, fmt.Errorf("%w: vault identity is held in %s, which is not reachable from this session", ErrKEKUnavailable, ref.Store)
	}
	var identity []byte
	var pending *pendingMove
	if s, ok := v.Store.(*osIdentityStore); ok {
		identity, pending, err = s.loadForOpen(ref.Account)
	} else {
		identity, err = v.Store.Load(ref.Account)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %v", ErrKEKUnavailable, ref.Store, err)
	}
	return identity, pending, nil
}

// KEK derives the wrapping key for a keyring with the given salt. It is the one place every opener of the
// vault goes through: an identity found only in an old-format keychain item is moved into the protected item
// when the returned KEK first unwraps a key, which proves the vault opens with exactly those bytes.
func (v VaultIdentity) KEK(salt []byte) (KEK, error) {
	identity, pending, err := v.load()
	if err != nil {
		return nil, err
	}
	defer zero(identity)
	k, err := IdentityKEK(identity, salt)
	if err != nil || pending == nil {
		if err != nil {
			pending.discard()
		}
		return k, err
	}
	return &confirmingKEK{inner: k, pending: pending}, nil
}

// confirmingKEK moves a pending old-format identity into the protected item after its first successful unwrap.
// The lock keeps Zero from wiping the key while an unwrap or wrap reads it.
type confirmingKEK struct {
	mu      sync.RWMutex
	inner   KEK
	zeroed  bool
	pending *pendingMove
	once    sync.Once
}

func (c *confirmingKEK) Wrap(dek []byte) ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.zeroed {
		return nil, ErrKEKUnavailable
	}
	return c.inner.Wrap(dek)
}

func (c *confirmingKEK) Unwrap(wrapped []byte) ([]byte, error) {
	c.mu.RLock()
	if c.zeroed {
		c.mu.RUnlock()
		return nil, ErrKEKUnavailable
	}
	dek, err := c.inner.Unwrap(wrapped)
	c.mu.RUnlock()
	if err == nil {
		c.once.Do(c.pending.confirm)
	}
	return dek, err
}

func (c *confirmingKEK) ID() string   { return c.inner.ID() }
func (c *confirmingKEK) Type() string { return c.inner.Type() }

// Zero wipes the derived key and drops a move that never happened.
func (c *confirmingKEK) Zero() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.zeroed = true
	ZeroKEK(c.inner)
	c.pending.discard()
}

// MigrateToKeyring moves a plaintext identity into the OS keyring, verifies
// the read-back, then removes the file and any opt-in marker. It also finishes
// a migration interrupted after the reference was written. It reports whether
// a plaintext file was removed.
func (v VaultIdentity) MigrateToKeyring() (bool, error) {
	loc, onDisk, err := v.Location()
	if err != nil || !onDisk {
		return false, err
	}
	if v.Store == nil {
		return false, ErrNoOSKeyring
	}
	fileIdentity, err := readIdentityFile(v.Path)
	if err != nil {
		if stillThere, _ := regularFileExists(v.Path); !stillThere {
			return false, nil // another process finished the migration
		}
		return false, err
	}
	defer zero(fileIdentity)

	if loc == IdentityInKeyring {
		held, err := v.Load()
		if err != nil {
			return false, err
		}
		defer zero(held)
		if subtle.ConstantTimeCompare(held, fileIdentity) != 1 {
			return false, fmt.Errorf("plaintext identity %q differs from the OS keyring item; left in place", v.Path)
		}
	} else if err := v.storeInKeyring(fileIdentity); err != nil {
		return false, err
	}

	if err := shredFile(v.Path); err != nil {
		return false, err
	}
	if err := removeIfExists(v.InsecureMarkerPath()); err != nil {
		return true, err
	}
	return true, nil
}

// RemoveKeyringItem deletes the keyring item and the reference to it, leaving a
// plaintext identity file alone. It undoes Provision.
func (v VaultIdentity) RemoveKeyringItem() error {
	ref, ok, err := v.readRef()
	if err != nil || !ok {
		return err
	}
	if v.Store != nil && v.Store.Name() == ref.Store {
		if err := v.Store.Delete(ref.Account); err != nil && !errors.Is(err, ErrIdentityNotFound) {
			return fmt.Errorf("delete keyring item: %w", err)
		}
	}
	return removeIfExists(v.RefPath())
}

// PromptsPerProcess reports that the identity sits in a macOS keychain item that asks for the keychain
// password on every read, so each process that opens the vault asks once. It reads the reference only,
// never the identity.
func (v VaultIdentity) PromptsPerProcess() (bool, error) {
	ref, ok, err := v.readRef()
	if err != nil || !ok {
		return false, err
	}
	return ref.Store == macKeychainStore && !plainMacIdentity(), nil
}

// ReferencedAccount returns the keyring account the reference names, and false when there is no reference.
func (v VaultIdentity) ReferencedAccount() (string, bool, error) {
	ref, ok, err := v.readRef()
	return ref.Account, ok, err
}

// RemovePlaintext overwrites and unlinks the plaintext identity file and its
// opt-in marker, leaving a keyring item and its reference alone.
func (v VaultIdentity) RemovePlaintext() error {
	if err := shredFile(v.Path); err != nil {
		return err
	}
	return removeIfExists(v.InsecureMarkerPath())
}

// Acknowledge records the opt-in for an existing plaintext identity.
func (v VaultIdentity) Acknowledge() error {
	return writeFileAtomic(v.InsecureMarkerPath(), nil)
}

// Remove deletes the identity wherever it lives, including the keyring item.
func (v VaultIdentity) Remove() error {
	ref, ok, err := v.readRef()
	if err != nil {
		return err
	}
	if ok && v.Store != nil && v.Store.Name() == ref.Store {
		if err := v.Store.Delete(ref.Account); err != nil && !errors.Is(err, ErrIdentityNotFound) {
			return fmt.Errorf("delete keyring item: %w", err)
		}
	}
	if err := shredFile(v.Path); err != nil {
		return err
	}
	for _, p := range []string{v.RefPath(), v.InsecureMarkerPath()} {
		if err := removeIfExists(p); err != nil {
			return err
		}
	}
	return nil
}

func (v VaultIdentity) storeInKeyring(identity []byte) error {
	if v.Store == nil {
		return ErrNoOSKeyring
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return fmt.Errorf("generate keyring account: %w", err)
	}
	account := "vault-" + hex.EncodeToString(suffix)

	if err := v.Store.Store(account, identity); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrNoOSKeyring, v.Store.Name(), err)
	}
	held, err := v.Store.Load(account)
	if err != nil {
		return v.removeUnused(account, fmt.Errorf("%w: %s read-back: %v", ErrNoOSKeyring, v.Store.Name(), err))
	}
	defer zero(held)
	if subtle.ConstantTimeCompare(held, identity) != 1 {
		return v.removeUnused(account, fmt.Errorf("%w: %s returned different bytes on read-back", ErrNoOSKeyring, v.Store.Name()))
	}

	b, err := json.Marshal(identityRef{Store: v.Store.Name(), Account: account})
	if err != nil {
		return err
	}
	if err := writeFileAtomic(v.RefPath(), b); err != nil {
		return v.removeUnused(account, fmt.Errorf("write keyring reference %q: %w", v.RefPath(), err))
	}
	return nil
}

// leftoverAdvisor is an IdentityStore that can say how to delete the item of an account by hand.
type leftoverAdvisor interface {
	LeftoverAdvice(account string) string
}

// removeUnused deletes the item just written for account, which nothing will use, and returns cause. When the
// delete fails, for example because the keychain is still waiting on the dialog of the read-back, the item stays and
// the error also wraps ErrIdentityLeft and says which item to delete.
func (v VaultIdentity) removeUnused(account string, cause error) error {
	err := v.Store.Delete(account)
	if err == nil || errors.Is(err, ErrIdentityNotFound) {
		return cause
	}
	advice := fmt.Sprintf("delete the %s item of account %s", v.Store.Name(), account)
	if a, ok := v.Store.(leftoverAdvisor); ok {
		advice = a.LeftoverAdvice(account)
	}
	return fmt.Errorf("%w; %w (%v): %s", cause, ErrIdentityLeft, err, advice)
}

func (v VaultIdentity) readRef() (identityRef, bool, error) {
	b, err := os.ReadFile(v.RefPath())
	if errors.Is(err, os.ErrNotExist) {
		return identityRef{}, false, nil
	}
	if err != nil {
		return identityRef{}, false, fmt.Errorf("%w: read %q: %v", ErrKEKUnavailable, v.RefPath(), err)
	}
	var ref identityRef
	if err := json.Unmarshal(b, &ref); err != nil || ref.Store == "" || !accountPattern.MatchString(ref.Account) {
		return identityRef{}, false, fmt.Errorf("%w: malformed keyring reference %q", ErrKEKUnavailable, v.RefPath())
	}
	return ref, true, nil
}

func decodeIdentity(out []byte) ([]byte, error) {
	text := bytes.TrimSpace(out)
	if len(text) == 0 {
		return nil, ErrIdentityNotFound
	}
	identity := make([]byte, hex.DecodedLen(len(text)))
	n, err := hex.Decode(identity, text)
	if err != nil || n != identitySize {
		zero(identity)
		return nil, errors.New("keyring item is not a hex-encoded 32-byte identity")
	}
	return identity[:n], nil
}

func validAccount(account string) error {
	if !accountPattern.MatchString(account) {
		return fmt.Errorf("invalid keyring account %q", account)
	}
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func regularFileExists(p string) (bool, error) {
	info, err := os.Stat(p)
	if err == nil {
		return !info.IsDir(), nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("stat %q: %w", p, err)
}

func removeIfExists(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %q: %w", p, err)
	}
	return nil
}

// shredFile overwrites a secret file with random bytes and syncs before
// unlinking. Journaling and copy-on-write filesystems may keep old blocks, so
// this narrows rather than closes the window; a missing file is not an error.
func shredFile(p string) error {
	f, err := os.OpenFile(p, os.O_WRONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		if info, statErr := f.Stat(); statErr == nil && info.Mode().IsRegular() {
			junk := make([]byte, info.Size())
			if _, randErr := rand.Read(junk); randErr == nil {
				if _, wErr := f.WriteAt(junk, 0); wErr == nil {
					_ = f.Sync()
				}
			}
		}
		_ = f.Close()
	}
	return removeIfExists(p)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
