// Package oskeystore keeps secrets in the operating system's credential store:
// the macOS login keychain, the Secret Service on Linux and BSD, and Windows
// Credential Manager.
//
// Older releases left items under other names, some created through the macOS
// security tool. Move and GetOrMigrate bring them to the current layout.
// "keylatch doctor --fix" repairs items with ResumeReown, then
// kek.MigrateLegacyKeychain, and re-owns items the running binary cannot read.
package oskeystore

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	ErrNotFound    = errors.New("oskeystore: item not found")
	ErrUnavailable = errors.New("oskeystore: OS keychain unavailable")
	ErrDenied      = errors.New("oskeystore: access denied or needs a prompt the session cannot show")
	ErrTooLarge    = errors.New("oskeystore: value exceeds the store's limit")
	// ErrExists: a store that never overwrites refused to write over an item.
	ErrExists = errors.New("oskeystore: item already exists")
	// ErrRejected: a Verify found the value definitively wrong for the vault; any other Verify error leaves the source alone.
	ErrRejected = errors.New("oskeystore: value rejected")
	// ErrChanged: the item no longer holds the value that was checked.
	ErrChanged = errors.New("oskeystore: item changed since it was read")
	// ErrLegacyKept: the value moved and was verified, but the old item could not be deleted.
	ErrLegacyKept = errors.New("oskeystore: moved, but the old item could not be removed")
	// ErrBusy: an earlier keychain request of this process timed out and is still waiting, usually on a dialog.
	ErrBusy = errors.New("oskeystore: an earlier keychain request of this process is still waiting on a dialog; answer or cancel that dialog")
)

const (
	ServiceSecret        = "dev.keylatch.secret" //nolint:gosec // G101: a service name, not a secret
	ServiceVaultIdentity = "dev.keylatch.vault-identity"
	// ServiceProtectedVaultIdentity holds the macOS vault identity in an item the OS only releases after the keychain password.
	ServiceProtectedVaultIdentity = "dev.keylatch.protected-vault-identity"
	ServiceFileKEK                = "dev.keylatch.file-kek"
	ServiceGatewayCredential      = "dev.keylatch.gateway-credential" //nolint:gosec // G101: a service name, not a secret

	// Items older releases created through the security tool; read only to move them.
	LegacyServiceVaultKEK = "keylatch-vault-kek"
	LegacyServiceBackend  = "keylatch-backend"

	FileKEKAccount = "default"

	// ReownService holds the copy of an item being re-owned; never shown as a user-facing service.
	ReownService = "dev.keylatch.reown"
)

// Store is one OS credential store. Get, Set and Delete act on one item;
// List returns the accounts of a service, sorted, without reading values or prompting.
type Store interface {
	Name() string
	Get(ctx context.Context, service, account string) ([]byte, error)
	Set(ctx context.Context, service, account string, value []byte) error
	Delete(ctx context.Context, service, account string) error
	List(ctx context.Context, service string) ([]string, error) // accounts, sorted, no values
}

// UnavailableError carries the user-facing reason; errors.Is(err, ErrUnavailable) holds.
type UnavailableError struct{ Reason string }

func (e *UnavailableError) Error() string {
	if e.Reason == "" {
		return ErrUnavailable.Error()
	}
	return e.Reason
}

func (e *UnavailableError) Is(target error) bool { return target == ErrUnavailable }

// asUnavailable turns any ErrUnavailable into an *UnavailableError so callers print one reason.
func asUnavailable(err error) error {
	if err == nil || !errors.Is(err, ErrUnavailable) {
		return err
	}
	var u *UnavailableError
	if errors.As(err, &u) {
		return u
	}
	return &UnavailableError{Reason: strings.TrimPrefix(err.Error(), ErrUnavailable.Error()+": ")}
}

// Default returns the platform store, or an *UnavailableError with a user-facing reason.
func Default() (Store, error) {
	if err := testGuard(); err != nil {
		return nil, err
	}
	if err := e2eDisabled(); err != nil {
		return nil, err
	}
	s, err := platformDefault()
	if err != nil {
		return nil, asUnavailable(err)
	}
	return s, nil
}

// Probe checks that s answers a metadata-only List of ServiceSecret, without prompting.
// An unavailable store is reported as an *UnavailableError.
func Probe(ctx context.Context, s Store) error {
	_, err := s.List(ctx, ServiceSecret)
	return asUnavailable(err)
}

// Item names one stored value.
type Item struct {
	Service string
	Account string
}

// Legacy is an item an older release left, possibly in another store.
type Legacy struct {
	Store Store
	Item  Item
}

// Move copies from into to (overwriting), reads it back, compares in constant time,
// then deletes from. A failed copy or check leaves from untouched; a failed delete returns ErrLegacyKept.
func Move(ctx context.Context, s Store, to Item, from Legacy) error {
	back, err := move(ctx, s, to, from)
	zero(back)
	return err
}

// move is Move that also returns the verified read-back, so a caller needs no second read of to.
// The copy is returned with ErrLegacyKept too; the caller zeroes it.
func move(ctx context.Context, s Store, to Item, from Legacy) ([]byte, error) {
	if from.Store == s && from.Item == to {
		return nil, nil
	}
	v, err := from.Store.Get(ctx, from.Item.Service, from.Item.Account)
	if err != nil {
		return nil, err
	}
	defer zero(v)
	existed := !errors.Is(Readable(ctx, s, to), ErrNotFound)
	if err := s.Set(ctx, to.Service, to.Account, v); err != nil {
		return nil, err
	}
	back, err := s.Get(ctx, to.Service, to.Account)
	if err != nil {
		dropUnverified(ctx, s, to, existed)
		// ErrNotFound must not escape: GetOrMigrate would read it as "no legacy item here".
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("oskeystore: read back %s: %s", to.Service, err)
		}
		return nil, fmt.Errorf("oskeystore: read back %s: %w", to.Service, err)
	}
	if subtle.ConstantTimeCompare(v, back) != 1 {
		zero(back)
		dropUnverified(ctx, s, to, existed)
		return nil, fmt.Errorf("oskeystore: read back of %s differs from the value written", to.Service)
	}
	if err := from.Store.Delete(ctx, from.Item.Service, from.Item.Account); err != nil && !errors.Is(err, ErrNotFound) {
		return back, fmt.Errorf("%w: %v", ErrLegacyKept, err)
	}
	return back, nil
}

// dropUnverified removes a target Move created and could not verify, so a later move retries the old item.
// A target that existed before the write is left as it is.
func dropUnverified(ctx context.Context, s Store, to Item, existed bool) {
	if !existed {
		_ = s.Delete(ctx, to.Service, to.Account)
	}
}

// GetOrMigrate returns item; when it is missing it first moves the first legacy item that exists
// and returns the verified copy of the move, without reading the target again.
// ErrLegacyKept from the move is not an error for the read.
func GetOrMigrate(ctx context.Context, s Store, item Item, legacy ...Legacy) ([]byte, error) {
	v, _, err := GetOrMigrateKept(ctx, s, item, legacy...)
	return v, err
}

// GetOrMigrateKept is GetOrMigrate that also returns the ErrLegacyKept of the move, so a caller can
// tell the user an old copy is still readable. kept is nil when nothing was left behind.
func GetOrMigrateKept(ctx context.Context, s Store, item Item, legacy ...Legacy) (v []byte, kept, err error) {
	v, err = s.Get(ctx, item.Service, item.Account)
	if !errors.Is(err, ErrNotFound) {
		return v, nil, err
	}
	for _, l := range legacy {
		back, err := move(ctx, s, item, l)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil && !errors.Is(err, ErrLegacyKept) {
			return nil, nil, err
		}
		if err != nil {
			kept = err
		}
		if back == nil {
			v, err = s.Get(ctx, item.Service, item.Account)
			return v, kept, err
		}
		return back, kept, nil
	}
	return nil, nil, ErrNotFound
}

// Verify judges the exact bytes about to be written under item: nil allows, an error wrapping ErrRejected
// drops the source, any other error keeps it.
type Verify func(item Item, value []byte) error

// Reown re-creates item from this process so its access list trusts the running binary.
// It goes through a staging copy, so an interruption never loses the value.
func Reown(ctx context.Context, s Store, item Item) error { return ReownVerified(ctx, s, item, nil) }

// ReownVerified is Reown that runs verify on the one value it read, before its first write.
func ReownVerified(ctx context.Context, s Store, item Item, verify Verify) error {
	if item.Service == ServiceProtectedVaultIdentity && !guardsReads(s) {
		return errors.New("oskeystore: the protected vault identity is only re-created through the password-on-read store")
	}
	v, err := s.Get(ctx, item.Service, item.Account)
	if err != nil {
		return err
	}
	defer zero(v)
	if verify != nil {
		if err := verify(item, v); err != nil {
			return err
		}
	}
	held := stagingItem(item)
	err = s.Set(ctx, held.Service, held.Account, v)
	if errors.Is(err, ErrExists) {
		// A store that never overwrites kept a copy of an earlier run; the live item was just read, so the copy is redundant.
		if err = s.Delete(ctx, held.Service, held.Account); err == nil || errors.Is(err, ErrNotFound) {
			err = s.Set(ctx, held.Service, held.Account, v)
		}
	}
	if err != nil {
		return err
	}
	if err := s.Delete(ctx, item.Service, item.Account); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if err := s.Set(ctx, item.Service, item.Account, v); err != nil {
		return err
	}
	back, err := s.Get(ctx, item.Service, item.Account)
	if err != nil {
		return fmt.Errorf("oskeystore: read back %s: %w", item.Service, err)
	}
	defer zero(back)
	if subtle.ConstantTimeCompare(v, back) != 1 {
		return fmt.Errorf("oskeystore: read back of %s differs from the value written", item.Service)
	}
	if err := s.Delete(ctx, held.Service, held.Account); err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("oskeystore: remove staging copy: %w", err)
	}
	return nil
}

// DeleteIfUnchanged deletes item only while it still holds want, so a value swapped in after a check survives.
// An item that is gone reports ErrNotFound.
func DeleteIfUnchanged(ctx context.Context, s Store, item Item, want []byte) error {
	if err := Readable(ctx, s, item); err != nil {
		return err
	}
	now, err := s.Get(ctx, item.Service, item.Account)
	if err != nil {
		return err
	}
	defer zero(now)
	if subtle.ConstantTimeCompare(now, want) != 1 {
		return ErrChanged
	}
	return s.Delete(ctx, item.Service, item.Account)
}

// Rejection is a staging row a Verify turned down: Err says why.
type Rejection struct {
	Item Item
	Err  error
}

// Resumed is what ResumeReownVerified did: re-owns finished, rows dropped as definitively wrong, rows kept unverified.
type Resumed struct {
	Done          int
	Dropped, Kept []Rejection
}

// ResumeReown finishes interrupted re-owns; a password-on-read store resumes only the vault identity, any other store the rest.
func ResumeReown(ctx context.Context, s Store) (int, error) {
	r, err := ResumeReownVerified(ctx, s, nil)
	return r.Done, err
}

// ResumeReownVerified is ResumeReown that runs verify on each staged value before it is written into the item.
// A row verify rejects is deleted if it still holds that value; any other verify error leaves the row.
func ResumeReownVerified(ctx context.Context, s Store, verify Verify) (Resumed, error) {
	var res Resumed
	accounts, err := s.List(ctx, ReownService)
	if err != nil {
		return res, err
	}
	var errs []error
	for _, acct := range accounts {
		svc, a, ok := strings.Cut(acct, "\n")
		if !ok || !resumable(s, svc, a) {
			continue
		}
		item := Item{Service: svc, Account: a}
		switch err := resumeOne(ctx, s, item, acct, verify); {
		case err == nil:
			res.Done++
		case errors.Is(err, ErrRejected):
			res.Dropped = append(res.Dropped, Rejection{Item: item, Err: err})
		case errors.Is(err, errKept):
			res.Kept = append(res.Kept, Rejection{Item: item, Err: err})
		default:
			errs = append(errs, err)
		}
	}
	return res, errors.Join(errs...)
}

// errKept marks a staging row left in place because its value could not be checked.
var errKept = errors.New("oskeystore: staged copy kept")

// resumable allows only the services and account shapes keylatch itself re-owns, so a planted staging
// row cannot make keylatch create an item of the attacker's choosing.
func resumable(s Store, service, account string) bool {
	if guardsReads(s) {
		return service == ServiceProtectedVaultIdentity && IsVaultIdentityAccount(account)
	}
	switch service {
	case ServiceSecret, ServiceGatewayCredential:
		return checkNames(service, account) == nil
	case ServiceFileKEK:
		return account == FileKEKAccount
	}
	return false
}

func resumeOne(ctx context.Context, s Store, item Item, stageAccount string, verify Verify) error {
	if err := Readable(ctx, s, item); errors.Is(err, ErrNotFound) {
		v, err := s.Get(ctx, ReownService, stageAccount)
		if err != nil {
			return err
		}
		defer zero(v)
		if verify != nil {
			if verr := verify(item, v); verr != nil {
				if !errors.Is(verr, ErrRejected) {
					return fmt.Errorf("%w: %w", errKept, verr)
				}
				if derr := DeleteIfUnchanged(ctx, s, Item{Service: ReownService, Account: stageAccount}, v); derr != nil && !errors.Is(derr, ErrNotFound) {
					return fmt.Errorf("%w: %w", errKept, derr)
				}
				return verr
			}
		}
		if err := s.Set(ctx, item.Service, item.Account, v); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, ErrDenied) {
		return err
	}
	if err := s.Delete(ctx, ReownService, stageAccount); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

func stagingItem(item Item) Item {
	return Item{Service: ReownService, Account: item.Service + "\n" + item.Account}
}

// vaultIdentityAccount is the shape of the accounts the vault identity uses.
var vaultIdentityAccount = regexp.MustCompile(`^vault-[0-9a-f]{16}$`)

// IsVaultIdentityAccount reports whether account has the shape of a vault identity account.
func IsVaultIdentityAccount(account string) bool { return vaultIdentityAccount.MatchString(account) }

// passwordGuarded marks a store whose items the OS only releases after the keychain password.
type passwordGuarded interface{ ReadsNeedPassword() bool }

func guardsReads(s Store) bool {
	g, ok := s.(passwordGuarded)
	return ok && g.ReadsNeedPassword()
}

type readabler interface {
	Readable(ctx context.Context, service, account string) error
}

// Readable reports whether this process can read item without a prompt:
// nil, ErrDenied, ErrNotFound. The value never leaves the platform code.
func Readable(ctx context.Context, s Store, item Item) error {
	if r, ok := s.(readabler); ok {
		return r.Readable(ctx, item.Service, item.Account)
	}
	v, err := s.Get(ctx, item.Service, item.Account)
	zero(v)
	return err
}

// Protection says how the OS guards an item's value, read from metadata only.
type Protection string

const (
	// ProtectionPasswordOnRead: the OS asks for the keychain password on every read, whichever process reads.
	ProtectionPasswordOnRead Protection = "password-on-read"
	// ProtectionDefault: the creating binary reads it without a prompt.
	ProtectionDefault Protection = "default"
	// ProtectionWeakened: the password requirement was removed, or any app may read.
	ProtectionWeakened Protection = "weakened"
	ProtectionUnknown  Protection = "unknown"
)

type protector interface {
	Protection(ctx context.Context, service, account string) (Protection, error)
}

// ProtectionOf reports how item is guarded; a store that cannot tell reports ProtectionUnknown.
// The value is never read and no prompt is shown.
func ProtectionOf(ctx context.Context, s Store, item Item) (Protection, error) {
	p, ok := s.(protector)
	if !ok {
		return ProtectionUnknown, nil
	}
	return p.Protection(ctx, item.Service, item.Account)
}

// PasswordPromptStore returns the macOS login keychain store whose items the OS only releases after the
// keychain password, on every read. Set replaces an item by delete and add, so an old access list never survives.
// Elsewhere it returns an *UnavailableError.
func PasswordPromptStore() (Store, error) {
	if err := testGuard(); err != nil {
		return nil, err
	}
	if err := e2eDisabled(); err != nil {
		return nil, err
	}
	s, err := platformPasswordPrompt()
	if err != nil {
		return nil, asUnavailable(err)
	}
	return s, nil
}

// DataProtectionLegacy is the read-and-delete view of the macOS data protection keychain,
// used only to move the old vault identity item. errSecMissingEntitlement reads as ErrNotFound.
// Everywhere else every call returns ErrNotFound.
func DataProtectionLegacy() Store {
	if testGuard() != nil {
		return absentStore{}
	}
	return dataProtectionLegacy()
}

type SigningKind string

const (
	SigningNotApplicable SigningKind = "not-applicable" // not macOS
	SigningUnknown       SigningKind = "unknown"        // macOS build without cgo
	SigningUnsigned      SigningKind = "unsigned"
	SigningAdHoc         SigningKind = "ad-hoc"
	SigningDeveloperID   SigningKind = "developer-id"
	SigningOther         SigningKind = "other"
)

type Signing struct {
	Kind   SigningKind
	TeamID string
}

// CodeSigning reports how the running binary is signed (macOS only).
func CodeSigning() Signing { return codeSigning() }

// checkNames rejects names no store can hold.
func checkNames(service, account string) error {
	for _, n := range []string{service, account} {
		if n == "" || !utf8.ValidString(n) || strings.ContainsRune(n, 0) {
			return errors.New("oskeystore: service and account must be non-empty UTF-8 without NUL")
		}
	}
	return nil
}

func zero(b []byte) { clear(b) }
