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
// password-protected store), the file key to its own item. A vault identity is written into the protected
// service only after check accepts it; the report lists what was dropped or kept unmoved.
// It reports how many items now live under the current names; a failure on one item does not stop the rest.
func MigrateLegacyKeychain(ctx context.Context, s oskeystore.Store, check IdentityCheck) (moved int, report IdentityReport, err error) {
	accounts, err := s.List(ctx, oskeystore.LegacyServiceVaultKEK)
	if err != nil {
		return 0, report, err
	}
	g := &identityGuard{check: check, report: &report}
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
				oskeystore.Legacy{Store: s, Item: oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: a}}, g)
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
			oskeystore.Legacy{Store: s, Item: oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: fileKeys[0]}}, nil)
		moved += n
		if err != nil {
			errs = append(errs, err)
		}
	case len(fileKeys) > 1:
		errs = append(errs, errors.New("several old keychain keys exist and none is a vault identity; keep one and remove the others in Keychain Access"))
	}
	return moved, report, errors.Join(errs...)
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

// IdentityCheck judges a stored vault identity (its hex text) for account. nil: it opens the vault keyring.
// RejectedIdentity: the keyring was read and the value definitively does not open it. Any other error:
// it could not be checked, so nothing is deleted or protected. Errors never hold the value.
type IdentityCheck func(account string, stored []byte) error

// ErrIdentityOfAnotherVault: the keyring reference does not name the account.
var ErrIdentityOfAnotherVault = errors.New("it belongs to another vault or profile")

type rejectedIdentity struct{ reason string }

func (r *rejectedIdentity) Error() string        { return r.reason }
func (r *rejectedIdentity) Is(target error) bool { return target == oskeystore.ErrRejected }

// RejectedIdentity is the IdentityCheck error for a value that definitively does not open the vault.
func RejectedIdentity(reason string) error { return &rejectedIdentity{reason: reason} }

// ParseStoredIdentity decodes the hex text a keychain item holds into the identity bytes.
func ParseStoredIdentity(stored []byte) ([]byte, error) { return decodeIdentity(stored) }

// RemovedIdentity is an item that definitively does not open the vault and was deleted; Reason never holds the value.
type RemovedIdentity struct{ Account, Reason string }

// KeptIdentity is an item left as it was because it could not be verified; Reason says why and what to do.
type KeptIdentity struct{ Account, Reason string }

// IdentityReport lists what a repair deleted and what it kept without protecting.
type IdentityReport struct {
	Removed []RemovedIdentity
	Kept    []KeptIdentity
}

// identityGuard runs check on every identity value before it is written into the protected service.
type identityGuard struct {
	check  IdentityCheck
	report *IdentityReport
}

// verdict remembers the value a check turned down, so only that value is deleted.
type verdict struct {
	bad    []byte
	err    error
	called bool
}

func (v *verdict) clear() { zero(v.bad) }

func (g *identityGuard) verify(v *verdict) oskeystore.Verify {
	return func(item oskeystore.Item, value []byte) error {
		v.called = true
		if g.check == nil {
			v.err = errors.New("no way to verify a vault identity")
			return v.err
		}
		if v.err = g.check(item.Account, value); v.err != nil {
			v.bad = slices.Clone(value)
		}
		return v.err
	}
}

func (g *identityGuard) keep(account string, err error) {
	g.report.Kept = append(g.report.Kept, KeptIdentity{Account: account, Reason: keptReason(err)})
}

// keptReason is one line: why the item was left alone and the next step.
func keptReason(err error) string {
	switch {
	case errors.Is(err, ErrIdentityOfAnotherVault):
		return "it belongs to another vault or profile and was left as it is; run `keylatch doctor --fix` with that vault's configuration (KEYLATCH_CONFIG_DIR)"
	case errors.Is(err, oskeystore.ErrDenied):
		return "it cannot be read without the keychain password and was left as it is; run `keylatch doctor --fix` from the macOS login session and approve the prompt"
	case errors.Is(err, oskeystore.ErrChanged):
		return "it changed while it was checked and was left as it is; run `keylatch doctor --fix` again"
	}
	return fmt.Sprintf("it could not be checked (%v) and was left as it is; run `keylatch doctor`, fix what it reports about the keyring, then run `keylatch doctor --fix` again", err)
}

// drop deletes the item a check rejected, but only while it still holds the rejected value.
func (g *identityGuard) drop(ctx context.Context, s oskeystore.Store, item oskeystore.Item, v *verdict) error {
	switch err := oskeystore.DeleteIfUnchanged(ctx, s, item, v.bad); {
	case err == nil:
		g.report.Removed = append(g.report.Removed, RemovedIdentity{Account: item.Account, Reason: v.err.Error()})
	case errors.Is(err, oskeystore.ErrNotFound):
	case errors.Is(err, oskeystore.ErrChanged), errors.Is(err, oskeystore.ErrDenied):
		g.keep(item.Account, err)
	default:
		return fmt.Errorf("remove the rejected vault identity item %q: %w", item.Account, err)
	}
	return nil
}

// ProtectVaultIdentities finishes interrupted re-owns of the vault identity, moves every vault identity kept
// in a plain login keychain item into the item macOS protects with the keychain password, and re-creates
// protected items that no longer ask for it. Each value goes through check on the bytes about to be written;
// one that definitively does not open the vault is deleted, one that cannot be checked stays as it is.
// It reports how many identities are now protected; a failure on one does not stop the rest.
func ProtectVaultIdentities(ctx context.Context, check IdentityCheck) (done int, report IdentityReport, err error) {
	if check == nil {
		return 0, report, errors.New("kek: no way to verify a vault identity item")
	}
	plain, err := openOSKeystore()
	if err != nil {
		return 0, report, err
	}
	protected, err := openPasswordPromptStore()
	if err != nil {
		return 0, report, err
	}
	g := &identityGuard{check: check, report: &report}
	var errs []error
	resumed, err := oskeystore.ResumeReownVerified(ctx, protected, func(item oskeystore.Item, value []byte) error {
		return g.check(item.Account, value)
	})
	done += resumed.Done
	for _, r := range resumed.Dropped {
		report.Removed = append(report.Removed, RemovedIdentity{Account: r.Item.Account, Reason: "interrupted re-own copy: " + r.Err.Error()})
	}
	for _, r := range resumed.Kept {
		g.keep(r.Item.Account, r.Err)
	}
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
				oskeystore.Legacy{Store: plain, Item: oskeystore.Item{Service: service, Account: a}}, g)
			done += n
			if err != nil {
				errs = append(errs, err)
			}
		}
	}
	held, err := protected.List(ctx, oskeystore.ServiceProtectedVaultIdentity)
	if err != nil {
		errs = append(errs, fmt.Errorf("list %s: %w", oskeystore.ServiceProtectedVaultIdentity, err))
		return done, report, errors.Join(errs...)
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
		n, err := g.reprotect(ctx, protected, item)
		done += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	return done, report, errors.Join(errs...)
}

// reprotect re-creates one weakened, default or unknown item, checking the value of the very read it re-creates from.
func (g *identityGuard) reprotect(ctx context.Context, protected oskeystore.Store, item oskeystore.Item) (int, error) {
	switch err := oskeystore.Readable(ctx, protected, item); {
	case errors.Is(err, oskeystore.ErrNotFound):
		return 0, nil
	case err != nil:
		g.keep(item.Account, err)
		return 0, nil
	}
	var v verdict
	defer v.clear()
	err := oskeystore.ReownVerified(ctx, protected, item, g.verify(&v))
	switch {
	case err == nil:
		return 1, nil
	case !v.called:
		g.keep(item.Account, fmt.Errorf("reading it failed: %w", err))
		return 0, nil
	case v.err == nil:
		return 0, fmt.Errorf("protect vault identity %q again: %w", item.Account, err)
	case errors.Is(v.err, oskeystore.ErrRejected):
		return 0, g.drop(ctx, protected, item, &v)
	}
	g.keep(item.Account, v.err)
	return 0, nil
}

// moveLegacy moves one legacy item into target. When the target already exists the legacy copy is only
// removed if it holds the same value, so a newer value is never overwritten. With a guard, a vault identity
// is written only after the guard's check accepts it; a rejected source is deleted, one that cannot be
// checked stays where it is.
func moveLegacy(ctx context.Context, s oskeystore.Store, target oskeystore.Item, from oskeystore.Legacy, g *identityGuard) (int, error) {
	account := from.Item.Account
	if err := oskeystore.Readable(ctx, s, target); errors.Is(err, oskeystore.ErrNotFound) {
		if g != nil {
			switch err := oskeystore.Readable(ctx, from.Store, from.Item); {
			case errors.Is(err, oskeystore.ErrNotFound):
				return 0, nil
			case err != nil:
				g.keep(account, err)
				return 0, nil
			}
		}
		var v verdict
		defer v.clear()
		co := createOnly{Store: s}
		if g != nil {
			co.guard, co.verdict = g, &v
		}
		err := oskeystore.Move(ctx, co, target, from)
		switch {
		case err == nil:
			return 1, nil
		case errors.Is(err, oskeystore.ErrLegacyKept):
			return 1, err
		case v.err != nil && errors.Is(v.err, oskeystore.ErrRejected):
			return 0, g.drop(ctx, from.Store, from.Item, &v)
		case v.err != nil:
			g.keep(account, v.err)
			return 0, nil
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

// createOnly refuses to write over an item another process created after the caller looked, and runs the
// guard's check on a vault identity before it is written.
type createOnly struct {
	oskeystore.Store
	guard   *identityGuard
	verdict *verdict
}

func (c createOnly) Readable(ctx context.Context, service, account string) error {
	return oskeystore.Readable(ctx, c.Store, oskeystore.Item{Service: service, Account: account})
}

func (c createOnly) Set(ctx context.Context, service, account string, value []byte) error {
	if err := oskeystore.Readable(ctx, c.Store, oskeystore.Item{Service: service, Account: account}); !errors.Is(err, oskeystore.ErrNotFound) {
		return errTargetAppeared
	}
	if c.guard != nil && service == oskeystore.ServiceProtectedVaultIdentity {
		if err := c.guard.verify(c.verdict)(oskeystore.Item{Service: service, Account: account}, value); err != nil {
			return err
		}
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
