package brokerstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
)

// Prior is a secret as it stood before a write: its value, version, dates and
// expiry, or the fact that there was none. Restore puts it back. It holds the
// plaintext until Wipe.
type Prior struct {
	path    string
	exists  bool
	value   []byte
	version int
	created time.Time
	updated time.Time
	expires *time.Time
}

// Wipe clears the held value.
func (p *Prior) Wipe() { clear(p.value) }

// Prior reads the secret at p for a later Restore. A path with no secret gives
// a Prior that restores to absence.
func (s *Store) Prior(_ context.Context, p string) (Prior, error) {
	if err := validPath(p); err != nil {
		return Prior{}, err
	}
	release := s.keys.HoldStoreKeys()
	defer release()
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.read(p)
	if errors.Is(err, backend.ErrNotFound) {
		return Prior{path: p}, nil
	}
	if err != nil {
		return Prior{}, err
	}
	value, _, err := s.decrypt(rec)
	if err != nil {
		return Prior{}, err
	}
	return Prior{path: p, exists: true, value: value, version: rec.Version, created: rec.Created, updated: rec.Updated, expires: rec.ExpiresAt}, nil
}

// Restore puts the secret back as it was when prior was read: the same value,
// version and expiry, with the version a write added taken away again, or no
// secret at all when there was none.
func (s *Store) Restore(_ context.Context, prior Prior) error {
	release := s.keys.HoldStoreKeys()
	defer release()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !prior.exists {
		if err := os.Remove(s.file(prior.path)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("brokerstore: %w", err)
		}
		return s.removeHistory(prior.path)
	}
	rec, err := s.encrypt(record{V: recordFormat, Path: prior.path, Version: prior.version, Created: prior.created, Updated: prior.updated, ExpiresAt: prior.expires}, prior.value)
	if err != nil {
		return err
	}
	if err := s.write(rec); err != nil {
		return err
	}
	// A write copies the record it replaces into the history under its own
	// version; the secret is current again, so that copy goes.
	if err := os.Remove(s.versionFile(prior.path, prior.version)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("brokerstore: %w", err)
	}
	return nil
}

// RestoreExpiry sets the expiry at p back to at, or clears it when at is nil.
func (s *Store) RestoreExpiry(_ context.Context, p string, at *time.Time) error {
	if err := validPath(p); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.read(p)
	if err != nil {
		return err
	}
	rec.ExpiresAt = at
	return s.write(rec)
}
