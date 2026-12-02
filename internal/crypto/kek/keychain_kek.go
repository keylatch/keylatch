package kek

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/oskeystore"
)

// keychainKEK wraps with a key held as an OS keychain item.
type keychainKEK struct {
	wrappingKey []byte
}

// KeychainKEK returns the KEK backed by the OS keychain item for the file backend. A key an older
// release left under the legacy service is moved to the current item on first use.
func KeychainKEK() (KEK, error) {
	store, err := openOSKeystore()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKEKUnavailable, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), identityStoreTimeout)
	defer cancel()
	item := oskeystore.Item{Service: oskeystore.ServiceFileKEK, Account: oskeystore.FileKEKAccount}
	text, kept, err := oskeystore.GetOrMigrateKept(ctx, store, item)
	if errors.Is(err, oskeystore.ErrNotFound) {
		legacy, lerr := legacyFileKEK(ctx, store)
		if lerr != nil {
			return nil, fmt.Errorf("%w: %v", ErrKEKUnavailable, lerr)
		}
		if len(legacy) > 0 {
			text, kept, err = oskeystore.GetOrMigrateKept(ctx, store, item, legacy...)
		}
	}
	defer zero(text)
	if kept != nil {
		warnFileKeyKept(kept)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: keychain key: %v", ErrKEKUnavailable, err)
	}
	return newKeychainKEK(text)
}

var fileKeyKeptWarned sync.Once

// warnFileKeyKept says once per process that a migration left the old copy of the file key in place.
func warnFileKeyKept(err error) {
	fileKeyKeptWarned.Do(func() {
		slog.Warn("an old copy of the vault key is still in the keychain; run `keylatch doctor --fix` from Terminal at the Mac, "+
			"or delete the old item in Keychain Access", "error", err)
	})
}

func newKeychainKEK(text []byte) (KEK, error) {
	hexKey := bytes.TrimSpace(text)
	if len(hexKey) < 64 {
		return nil, fmt.Errorf("%w: keychain key has unexpected length", ErrKEKUnavailable)
	}
	key := make([]byte, 32)
	if _, err := hex.Decode(key, hexKey[:64]); err != nil {
		zero(key)
		return nil, fmt.Errorf("%w: keychain key is not hex-encoded", ErrKEKUnavailable)
	}
	return &keychainKEK{wrappingKey: key}, nil
}

// legacyFileKEK finds the one item an older release stored the file key in: the account under the
// legacy service that is not a vault identity.
func legacyFileKEK(ctx context.Context, store oskeystore.Store) ([]oskeystore.Legacy, error) {
	accounts, err := store.List(ctx, oskeystore.LegacyServiceVaultKEK)
	if err != nil {
		return nil, err
	}
	candidates := slices.DeleteFunc(slices.Clone(accounts), func(a string) bool { return a == "" || oskeystore.IsVaultIdentityAccount(a) })
	switch len(candidates) {
	case 0:
		return nil, nil
	case 1:
		return []oskeystore.Legacy{{Store: store, Item: oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: candidates[0]}}}, nil
	}
	return nil, errors.New("several old keychain keys exist; run 'keylatch doctor --fix' to choose")
}

// MigrateLegacyKeychain moves every item older releases left under the legacy vault key service:
// vault identities to the protected identity item (or the plain identity service where the OS has no
// password-protected store), the file key to its own item.
// It reports how many items now live under the current names; a failure on one item does not stop the rest.
func MigrateLegacyKeychain(ctx context.Context, s oskeystore.Store) (moved int, err error) {
	accounts, err := s.List(ctx, oskeystore.LegacyServiceVaultKEK)
	if err != nil {
		return 0, err
	}
	var errs []error
	var fileKeys []string
	var identities oskeystore.Store
	var identityService string
	for _, a := range accounts {
		switch {
		case a == "":
		case oskeystore.IsVaultIdentityAccount(a):
			if identities == nil {
				if identities, identityService, err = identityTarget(s); err != nil {
					errs = append(errs, fmt.Errorf("move vault identity %q: %w", a, err))
					continue
				}
			}
			n, err := moveLegacy(ctx, identities,
				oskeystore.Item{Service: identityService, Account: a},
				oskeystore.Legacy{Store: s, Item: oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: a}})
			moved += n
			if err != nil {
				errs = append(errs, err)
			}
		default:
			fileKeys = append(fileKeys, a)
		}
	}
	switch {
	case len(fileKeys) == 1:
		n, err := moveLegacy(ctx, s, oskeystore.Item{Service: oskeystore.ServiceFileKEK, Account: oskeystore.FileKEKAccount},
			oskeystore.Legacy{Store: s, Item: oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: fileKeys[0]}})
		moved += n
		if err != nil {
			errs = append(errs, err)
		}
	case len(fileKeys) > 1:
		errs = append(errs, errors.New("several old keychain keys exist and none is a vault identity; keep one and remove the others in Keychain Access"))
	}
	return moved, errors.Join(errs...)
}

// identityTarget is where a legacy vault identity moves: the password-on-read store where the OS has
// one, else the plain store under the plain identity service.
func identityTarget(plain oskeystore.Store) (oskeystore.Store, string, error) {
	protected, err := openPasswordPromptStore()
	switch {
	case errors.Is(err, oskeystore.ErrUnavailable):
		return plain, oskeystore.ServiceVaultIdentity, nil
	case err != nil:
		return nil, "", err
	}
	return protected, oskeystore.ServiceProtectedVaultIdentity, nil
}

// IdentityCheck reports whether identity opens the vault keyring whose reference names account.
// Its error says why not and never holds the identity.
type IdentityCheck func(account string, identity []byte) error

// RemovedIdentity is an item at the protected vault identity service that could not be verified and was
// deleted; Reason never holds the value.
type RemovedIdentity struct {
	Account string
	Reason  string
}

// ProtectVaultIdentities finishes interrupted re-owns of the vault identity, moves every vault identity
// kept in a plain login keychain item (the current plain service and the legacy one) into the item macOS
// protects with the keychain password, and re-creates protected items that no longer ask for it
// (weakened, default or of unknown state), but only when check shows the value opens the vault keyring.
// An item that cannot be read, or whose value does not open it, may be planted: it is deleted, not
// re-protected, and listed in removed. It reports how many identities are now protected; a failure on
// one does not stop the rest.
func ProtectVaultIdentities(ctx context.Context, check IdentityCheck) (done int, removed []RemovedIdentity, err error) {
	if check == nil {
		return 0, nil, errors.New("kek: no way to verify a vault identity item")
	}
	plain, err := openOSKeystore()
	if err != nil {
		return 0, nil, err
	}
	protected, err := openPasswordPromptStore()
	if err != nil {
		return 0, nil, err
	}
	var errs []error
	resumed, err := oskeystore.ResumeReown(ctx, protected)
	done += resumed
	if err != nil {
		errs = append(errs, fmt.Errorf("finish interrupted re-owns of the vault identity: %w", err))
	}
	for _, service := range []string{oskeystore.ServiceVaultIdentity, oskeystore.LegacyServiceVaultKEK} {
		accounts, err := plain.List(ctx, service)
		if err != nil {
			errs = append(errs, fmt.Errorf("list %s: %w", service, err))
			continue
		}
		for _, a := range accounts {
			if service == oskeystore.LegacyServiceVaultKEK && !oskeystore.IsVaultIdentityAccount(a) {
				continue
			}
			n, err := moveLegacy(ctx, protected,
				oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: a},
				oskeystore.Legacy{Store: plain, Item: oskeystore.Item{Service: service, Account: a}})
			done += n
			if err != nil {
				errs = append(errs, err)
			}
		}
	}
	held, err := protected.List(ctx, oskeystore.ServiceProtectedVaultIdentity)
	if err != nil {
		errs = append(errs, fmt.Errorf("list %s: %w", oskeystore.ServiceProtectedVaultIdentity, err))
		return done, removed, errors.Join(errs...)
	}
	for _, a := range held {
		item := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: a}
		p, err := oskeystore.ProtectionOf(ctx, protected, item)
		if err != nil {
			errs = append(errs, fmt.Errorf("check the protection of vault identity %q: %w", a, err))
			continue
		}
		if p == oskeystore.ProtectionPasswordOnRead {
			continue
		}
		if reason := unverifiedReason(ctx, protected, item, check); reason != "" {
			if err := protected.Delete(ctx, item.Service, item.Account); err != nil && !errors.Is(err, oskeystore.ErrNotFound) {
				errs = append(errs, fmt.Errorf("remove the unverified vault identity item %q (%s): %w", a, reason, err))
				continue
			}
			removed = append(removed, RemovedIdentity{Account: a, Reason: reason})
			continue
		}
		if err := oskeystore.Reown(ctx, protected, item); err != nil {
			errs = append(errs, fmt.Errorf("protect vault identity %q again: %w", a, err))
			continue
		}
		done++
	}
	return done, removed, errors.Join(errs...)
}

// unverifiedReason returns why the value of item cannot be trusted, or "" when it opens the vault keyring.
// The item is read only when this process may do so without a prompt.
func unverifiedReason(ctx context.Context, s oskeystore.Store, item oskeystore.Item, check IdentityCheck) string {
	switch err := oskeystore.Readable(ctx, s, item); {
	case errors.Is(err, oskeystore.ErrNotFound):
		return "the item vanished while it was checked"
	case errors.Is(err, oskeystore.ErrDenied):
		return "it cannot be read without a prompt, so another program may have created it"
	case err != nil:
		return "reading it failed"
	}
	text, err := s.Get(ctx, item.Service, item.Account)
	defer zero(text)
	if err != nil {
		return "reading it failed"
	}
	identity, err := decodeIdentity(text)
	defer zero(identity)
	if err != nil {
		return "its value is not a vault identity"
	}
	if err := check(item.Account, identity); err != nil {
		return err.Error()
	}
	return ""
}

// moveLegacy moves one legacy item into target. When the target already exists the legacy copy is only
// removed if it holds the same value, so a newer value is never overwritten.
func moveLegacy(ctx context.Context, s oskeystore.Store, target oskeystore.Item, from oskeystore.Legacy) (int, error) {
	account := from.Item.Account
	if err := oskeystore.Readable(ctx, s, target); errors.Is(err, oskeystore.ErrNotFound) {
		err := oskeystore.Move(ctx, createOnly{s}, target, from)
		switch {
		case err == nil:
			return 1, nil
		case errors.Is(err, oskeystore.ErrLegacyKept):
			return 1, err
		case !errors.Is(err, errTargetAppeared):
			return 0, fmt.Errorf("move keychain item %q: %w", account, err)
		}
	}
	have, err := s.Get(ctx, target.Service, target.Account)
	if err != nil {
		return 0, fmt.Errorf("read keychain item %q: %w", target.Service, err)
	}
	defer zero(have)
	old, err := from.Store.Get(ctx, from.Item.Service, account)
	if err != nil {
		return 0, fmt.Errorf("read old keychain item %q: %w", account, err)
	}
	defer zero(old)
	if subtle.ConstantTimeCompare(have, old) != 1 {
		return 0, fmt.Errorf("old keychain item %q differs from the current one; kept", account)
	}
	if err := from.Store.Delete(ctx, from.Item.Service, account); err != nil {
		return 0, fmt.Errorf("remove old keychain item %q: %w", account, err)
	}
	return 1, nil
}

var errTargetAppeared = errors.New("the keychain item appeared during the move")

// createOnly refuses to write over an item another process created after the caller looked.
type createOnly struct{ oskeystore.Store }

func (c createOnly) Readable(ctx context.Context, service, account string) error {
	return oskeystore.Readable(ctx, c.Store, oskeystore.Item{Service: service, Account: account})
}

func (c createOnly) Set(ctx context.Context, service, account string, value []byte) error {
	if err := oskeystore.Readable(ctx, c.Store, oskeystore.Item{Service: service, Account: account}); !errors.Is(err, oskeystore.ErrNotFound) {
		return errTargetAppeared
	}
	return c.Store.Set(ctx, service, account, value)
}

// Wrap encrypts dek using XChaCha20-Poly1305 keyed by the keychain key.
func (k *keychainKEK) Wrap(dek []byte) ([]byte, error) {
	ct, nonce, err := envelope.SealXChaCha20(k.wrappingKey, dek, nil)
	if err != nil {
		return nil, fmt.Errorf("kek: keychain wrap: %w", err)
	}
	result := make([]byte, len(nonce)+len(ct))
	copy(result, nonce)
	copy(result[len(nonce):], ct)
	return result, nil
}

// Unwrap decrypts a blob produced by Wrap.
func (k *keychainKEK) Unwrap(wrapped []byte) ([]byte, error) {
	const nonceLen = 24
	if len(wrapped) < nonceLen {
		return nil, ErrKEKUnavailable
	}
	dek, err := envelope.Open(envelope.XChaCha20Poly1305, k.wrappingKey, wrapped[nonceLen:], wrapped[:nonceLen], nil)
	if err != nil {
		return nil, ErrKEKUnavailable
	}
	return dek, nil
}

// ID is the name earlier releases recorded for this key, so existing keyring files still match.
func (k *keychainKEK) ID() string { return oskeystore.LegacyServiceVaultKEK }

// Type returns the KEK provider type.
func (k *keychainKEK) Type() string { return "keychain" }
