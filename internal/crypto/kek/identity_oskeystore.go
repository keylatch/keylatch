package kek

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"

	"github.com/keylatch/keylatch/internal/oskeystore"
)

// openOSKeystore and openPasswordPromptStore are replaced in tests.
var (
	openOSKeystore          = oskeystore.Default
	openPasswordPromptStore = oskeystore.PasswordPromptStore
)

const (
	// A denied read of an item that exists: cancelled, wrong password, or no session to ask in.
	msgPasswordNeeded = "the vault identity needs the login keychain password, which cannot be asked over SSH; " + oskeystore.VaultIdentitySSHAdvice
	// A denied read of an old copy that is not in the protected item yet: it stays where it is and nothing is returned from it.
	msgNotYetProtected = "the vault identity is not yet protected by macOS; run `keylatch doctor --fix` at the Mac, " +
		"or there switch the vault to a passphrase with `keylatch config keys rotate --to passphrase`"
	// An item at the protected service that macOS would release without the password: never read.
	msgWrongProtection = "the vault identity item in the macOS keychain does not ask for the keychain password, " +
		"so it was not read; run `keylatch doctor --fix` from Terminal at the Mac"
)

// macKeychainStore names the macOS identity store in a keyring reference.
const macKeychainStore = "macos-keychain"

// heldIdentities keeps an identity read from the protected item for the rest of the process, so one
// process asks for the keychain password once however many stores it opens. The lock is held across a
// read so concurrent loads share one prompt.
var heldIdentities = struct {
	sync.Mutex
	byAccount map[string][]byte
}{byAccount: map[string][]byte{}}

// dropHeldLocked zeroes and forgets the identity of account; the caller holds heldIdentities.
func dropHeldLocked(account string) {
	zero(heldIdentities.byAccount[account])
	delete(heldIdentities.byAccount, account)
}

var legacyKeptWarned sync.Once

// warnLegacyKept says once per process that a migration left the old, unprotected copy in place.
func warnLegacyKept(err error) {
	legacyKeptWarned.Do(func() {
		slog.Warn("an old copy of the vault identity is still in the keychain and readable without the keychain password; "+
			"run `keylatch doctor --fix` from Terminal at the Mac, or delete the old item in Keychain Access", "error", err)
	})
}

// osIdentityStore keeps the vault identity as one OS keychain item per account,
// stored as the hex text earlier releases wrote.
type osIdentityStore struct {
	store   oskeystore.Store
	name    string
	service string
	// legacy lists the items older releases kept this account in.
	legacy func(account string) []oskeystore.Legacy
	// prompting: every read of store asks for a password, so an item is read only when macOS enforces that,
	// a value read is kept for the process and a denied read gets a message that says what to do.
	prompting bool
}

func newSecretServiceIdentityStore() IdentityStore {
	store, err := openOSKeystore()
	if err != nil {
		return nil
	}
	return &osIdentityStore{store: store, name: "secret-service", service: oskeystore.ServiceVaultIdentity}
}

// newMacIdentityStore keeps identities in the login keychain behind the keychain password. Either store
// being unavailable gives nil, which leads to the passphrase identity.
func newMacIdentityStore() IdentityStore {
	plain, err := openOSKeystore()
	if err != nil {
		return nil
	}
	if plainMacIdentity() {
		return &osIdentityStore{store: plain, name: macKeychainStore, service: oskeystore.ServiceVaultIdentity}
	}
	protected, err := openPasswordPromptStore()
	if err != nil {
		return nil
	}
	return &osIdentityStore{
		store:     protected,
		name:      macKeychainStore,
		service:   oskeystore.ServiceProtectedVaultIdentity,
		legacy:    func(account string) []oskeystore.Legacy { return macOSLegacyIdentities(plain, account) },
		prompting: true,
	}
}

func (s *osIdentityStore) Name() string { return s.name }

func (s *osIdentityStore) item(account string) oskeystore.Item {
	return oskeystore.Item{Service: s.service, Account: account}
}

// macOSLegacyIdentities lists where earlier releases kept an identity: the plain login keychain item
// of the previous layout, the one the security tool wrote, then the data protection keychain.
func macOSLegacyIdentities(plain oskeystore.Store, account string) []oskeystore.Legacy {
	old := oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: account}
	return []oskeystore.Legacy{
		{Store: plain, Item: oskeystore.Item{Service: oskeystore.ServiceVaultIdentity, Account: account}},
		{Store: plain, Item: old},
		{Store: oskeystore.DataProtectionLegacy(), Item: old},
	}
}

func (s *osIdentityStore) legacies(account string) []oskeystore.Legacy {
	if s.legacy == nil {
		return nil
	}
	return s.legacy(account)
}

// Load returns the identity. An old-format copy is returned where it is, never moved: nothing is written
// into the protected item until a vault has opened with the value (see VaultIdentity.KEK).
func (s *osIdentityStore) Load(account string) ([]byte, error) {
	identity, pending, err := s.loadForOpen(account)
	pending.discard()
	return identity, err
}

// loadForOpen is Load that also returns the pending move of an old-format copy; nil when the identity
// came from the protected item.
func (s *osIdentityStore) loadForOpen(account string) ([]byte, *pendingMove, error) {
	if err := validAccount(account); err != nil {
		return nil, nil, err
	}
	heldIdentities.Lock()
	defer heldIdentities.Unlock()
	if s.prompting {
		if held, ok := heldIdentities.byAccount[account]; ok {
			return slices.Clone(held), nil, nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), identityStoreTimeout)
	defer cancel()
	if s.prompting {
		if err := s.requireProtected(ctx, account); err != nil {
			return nil, nil, err
		}
	}
	item := s.item(account)
	text, err := s.store.Get(ctx, item.Service, item.Account)
	var old oskeystore.Legacy
	fromOld := false
	if errors.Is(err, oskeystore.ErrNotFound) {
		text, old, err = s.readOld(ctx, account)
		fromOld = err == nil
	}
	if err != nil {
		zero(text)
		if errors.Is(err, oskeystore.ErrNotFound) {
			return nil, nil, ErrIdentityNotFound
		}
		return nil, nil, s.loadError(ctx, account, err)
	}
	identity, err := decodeIdentity(text)
	if err != nil {
		zero(text)
		return nil, nil, err
	}
	if fromOld {
		return identity, &pendingMove{store: s, account: account, from: old, text: text}, nil
	}
	zero(text)
	if s.prompting {
		dropHeldLocked(account)
		heldIdentities.byAccount[account] = slices.Clone(identity)
	}
	return identity, nil, nil
}

// readOld reads the first old-format copy that exists, without writing anywhere.
func (s *osIdentityStore) readOld(ctx context.Context, account string) ([]byte, oskeystore.Legacy, error) {
	for _, l := range s.legacies(account) {
		v, err := l.Store.Get(ctx, l.Item.Service, l.Item.Account)
		if errors.Is(err, oskeystore.ErrNotFound) {
			continue
		}
		return v, l, err
	}
	return nil, oskeystore.Legacy{}, oskeystore.ErrNotFound
}

// pendingMove is an old-format identity copy that is still to be moved into the protected item once a
// vault has opened with exactly its bytes.
type pendingMove struct {
	mu      sync.Mutex
	store   *osIdentityStore
	account string
	from    oskeystore.Legacy
	text    []byte
}

// discard zeroes the copy without moving it; safe on nil.
func (p *pendingMove) discard() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	zero(p.text)
	p.text = nil
}

var moveFailedWarned sync.Once

// confirm moves the copy, once: create-only, read back and compare, then delete the old copy only while
// it still holds the same bytes. A failure is a warning, never an error, and leaves the old copy. The
// identity the vault opened with is held either way, so later KEKs in this process neither read the old
// copy again nor retry the move.
func (p *pendingMove) confirm() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.text == nil {
		return
	}
	defer func() { zero(p.text); p.text = nil }()
	if p.store.prompting {
		if identity, err := decodeIdentity(p.text); err == nil {
			holdIdentity(p.account, identity)
		}
	}
	if err := p.move(); err != nil {
		moveFailedWarned.Do(func() {
			slog.Warn("the vault opened, but its identity could not be moved into the protected keychain item; the old copy was kept; "+
				"run `keylatch doctor --fix` at the Mac", "error", err)
		})
	}
}

// holdIdentity keeps identity (taking ownership) as the held value of account.
func holdIdentity(account string, identity []byte) {
	heldIdentities.Lock()
	defer heldIdentities.Unlock()
	dropHeldLocked(account)
	heldIdentities.byAccount[account] = identity
}

func (p *pendingMove) move() error {
	s := p.store
	ctx, cancel := context.WithTimeout(context.Background(), identityStoreTimeout)
	defer cancel()
	target := s.item(p.account)
	if err := (createOnly{Store: s.store}).Set(ctx, target.Service, target.Account, p.text); err != nil {
		if errors.Is(err, errTargetAppeared) || errors.Is(err, oskeystore.ErrExists) {
			return p.reconcile(ctx, target)
		}
		return err
	}
	back, err := s.store.Get(ctx, target.Service, target.Account)
	if err != nil {
		// The item is ours and holds the verified bytes; a delete by name could remove a value another process wrote since.
		return fmt.Errorf("read back %s: %w", target.Service, err)
	}
	defer zero(back)
	if subtle.ConstantTimeCompare(p.text, back) != 1 {
		// Only what was read back goes: another process may have replaced the item since.
		deleteIfHolds(ctx, s.store, target, back)
		return fmt.Errorf("read back of %s differs from the value written", target.Service)
	}
	p.removeOld(ctx)
	return nil
}

// deleteIfHolds deletes item only while it still holds want. It reads the value itself: Readable, which
// DeleteIfUnchanged starts with, is denied for an item that asks for the password.
func deleteIfHolds(ctx context.Context, s oskeystore.Store, item oskeystore.Item, want []byte) {
	now, err := s.Get(ctx, item.Service, item.Account)
	if err != nil {
		return
	}
	defer zero(now)
	if subtle.ConstantTimeCompare(now, want) == 1 {
		_ = s.Delete(ctx, item.Service, item.Account)
	}
}

// reconcile handles a protected item that is already there: it is never overwritten; an equal one lets the
// old copy go, a different one is reported without any value.
func (p *pendingMove) reconcile(ctx context.Context, target oskeystore.Item) error {
	have, err := p.store.store.Get(ctx, target.Service, target.Account)
	if err != nil {
		return fmt.Errorf("read the protected item: %w", err)
	}
	defer zero(have)
	if subtle.ConstantTimeCompare(p.text, have) != 1 {
		slog.Warn("the protected vault identity item differs from the identity that opens the vault; run `keylatch doctor`",
			"account", p.account)
		return nil
	}
	p.removeOld(ctx)
	return nil
}

// removeOld deletes the old copy only while it still holds the bytes the vault opened with.
func (p *pendingMove) removeOld(ctx context.Context) {
	if err := oskeystore.DeleteIfUnchanged(ctx, p.from.Store, p.from.Item, p.text); err != nil && !errors.Is(err, oskeystore.ErrNotFound) {
		warnLegacyKept(err)
	}
}

// requireProtected refuses to read an item macOS would release without the keychain password: a default or
// weakened item, or one whose state cannot be told. A missing item passes, so an older copy can move in.
func (s *osIdentityStore) requireProtected(ctx context.Context, account string) error {
	p, err := oskeystore.ProtectionOf(ctx, s.store, s.item(account))
	switch {
	case errors.Is(err, oskeystore.ErrNotFound), err == nil && p == oskeystore.ProtectionPasswordOnRead:
		return nil
	case err != nil:
		return fmt.Errorf("%s: check the protection of the vault identity: %w", s.name, err)
	}
	return fmt.Errorf("%s: %s (it is %s)", s.name, msgWrongProtection, p)
}

// loadError explains a denied read. The item existing means the password was refused or cannot be
// asked; the item missing means the older copy could not be read, and it is still in place.
func (s *osIdentityStore) loadError(ctx context.Context, account string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w: no answer to the keychain within %s", s.name, err, identityStoreTimeout)
	}
	if !s.prompting || !errors.Is(err, oskeystore.ErrDenied) {
		return fmt.Errorf("%s: %w", s.name, err)
	}
	msg := msgPasswordNeeded
	if errors.Is(oskeystore.Readable(ctx, s.store, s.item(account)), oskeystore.ErrNotFound) {
		msg = msgNotYetProtected
	}
	return fmt.Errorf("%s: %w: %s", s.name, err, msg)
}

// LeftoverAdvice says how to remove the item of account by hand: the command that deletes it, and the item as
// the keychain shows it.
func (s *osIdentityStore) LeftoverAdvice(account string) string {
	item := fmt.Sprintf("%q (service %s, account %s)", oskeystore.ItemLabel(s.service, account), s.service, account)
	if s.prompting {
		return fmt.Sprintf("once the keychain dialog is closed, run `security delete-generic-password -s %s -a %s`, "+
			"or delete the item %s from the login keychain in Keychain Access", s.service, account, item)
	}
	return fmt.Sprintf("run `secret-tool clear application keylatch purpose %s account %s`, or delete the item %s "+
		"from your keyring, for example in Seahorse or KWalletManager", oskeystore.SecretServicePurpose(s.service), account, item)
}

func (s *osIdentityStore) Store(account string, identity []byte) error {
	if err := validAccount(account); err != nil {
		return err
	}
	text := make([]byte, hex.EncodedLen(len(identity)))
	hex.Encode(text, identity)
	defer zero(text)
	// A value held for this account is stale once the item is written; the next load reads the item itself.
	heldIdentities.Lock()
	defer heldIdentities.Unlock()
	dropHeldLocked(account)
	ctx, cancel := context.WithTimeout(context.Background(), identityStoreTimeout)
	defer cancel()
	if err := s.store.Set(ctx, s.service, account, text); err != nil {
		return fmt.Errorf("%s: %w", s.name, err)
	}
	return nil
}

func (s *osIdentityStore) Delete(account string) error {
	if err := validAccount(account); err != nil {
		return err
	}
	// Forgotten first and again after the deletes, so a delete that fails midway never leaves a held copy.
	heldIdentities.Lock()
	defer heldIdentities.Unlock()
	defer dropHeldLocked(account)
	dropHeldLocked(account)
	ctx, cancel := context.WithTimeout(context.Background(), identityStoreTimeout)
	defer cancel()
	found := false
	targets := []oskeystore.Legacy{{Store: s.store, Item: s.item(account)}}
	targets = append(targets, s.legacies(account)...)
	for _, t := range targets {
		err := t.Store.Delete(ctx, t.Item.Service, t.Item.Account)
		if errors.Is(err, oskeystore.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		found = true
	}
	if !found {
		return ErrIdentityNotFound
	}
	return nil
}
