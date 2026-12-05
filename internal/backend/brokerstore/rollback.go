package brokerstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
)

// ErrSuperseded means a write could not be undone because the secret has been
// changed, replaced or deleted since: the later change is left as it is.
var ErrSuperseded = errors.New("brokerstore: the secret changed after the write that was to be undone")

// Prior is a secret as it stood before a write: its value, version, dates and
// expiry, or the fact that there was none. It holds the plaintext until Wipe.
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

// Written identifies what a write left in the store: the version, the dates and
// the expiry. Restore and RestoreExpiry act only while the secret still is that.
type Written struct {
	path    string
	version int
	created time.Time
	updated time.Time
	expires *time.Time
}

// stillWritten reads the record at w's path and returns ErrSuperseded unless it
// is still the one w describes. With sameDates false only the version and the
// creation stamp are compared, so a later expiry on the same secret does not
// keep it from being removed. The caller holds mu.
func (s *Store) stillWritten(w Written, sameDates bool) (record, error) {
	rec, err := s.read(w.path)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return rec, ErrSuperseded
		}
		return rec, err
	}
	if rec.Version != w.version || !rec.Created.Equal(w.created) {
		return rec, ErrSuperseded
	}
	if sameDates && (!rec.Updated.Equal(w.updated) || !sameTime(rec.ExpiresAt, w.expires)) {
		return rec, ErrSuperseded
	}
	return rec, nil
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// Restore puts the secret back as prior had it, the same value, version and
// expiry, with the version the write added taken away, or removes it when there
// was none. It changes nothing and returns ErrSuperseded when the secret is no
// longer what w says the write left.
func (s *Store) Restore(_ context.Context, prior Prior, w Written) error {
	release := s.keys.HoldStoreKeys()
	defer release()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.stillWritten(w, prior.exists); err != nil {
		return err
	}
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

// SetExpiryWithPrior records when the credential at p expires, as SetExpiry
// does, and returns the expiry it replaced and the stamp of what it left, taken
// under one hold of the lock.
func (s *Store) SetExpiryWithPrior(_ context.Context, p string, at time.Time) (*time.Time, Written, error) {
	if err := validPath(p); err != nil {
		return nil, Written{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.read(p)
	if err != nil {
		return nil, Written{}, err
	}
	before := rec.ExpiresAt
	at = at.UTC()
	rec.ExpiresAt = &at
	if err := s.write(rec); err != nil {
		return nil, Written{}, err
	}
	return before, Written{path: p, version: rec.Version, created: rec.Created, updated: rec.Updated, expires: &at}, nil
}

// RestoreExpiry sets the expiry back to before, or clears it when that is nil.
// It changes nothing and returns ErrSuperseded when the secret was rewritten or
// given another expiry since w.
func (s *Store) RestoreExpiry(_ context.Context, before *time.Time, w Written) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.stillWritten(w, true)
	if err != nil {
		return err
	}
	rec.ExpiresAt = before
	return s.write(rec)
}
