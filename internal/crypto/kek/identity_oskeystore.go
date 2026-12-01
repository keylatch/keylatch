package kek

import (
	"context"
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
	msgPasswordNeeded = "the vault identity needs the login keychain password, typed at this Mac; it cannot be asked over SSH: " +
		"open the vault once at the Mac, or move the key with `keylatch config keys rotate --to passphrase` from there"
	// A denied move into the protected item: the old copy is kept and nothing is returned from it.
	msgNotYetProtected = "the vault identity is not yet protected by macOS; run `keylatch doctor --fix` from Terminal at the Mac"
	// An item at the protected service that macOS would release without the password: never read.
	msgWrongProtection = "the vault identity item in the macOS keychain does not ask for the keychain password, " +
		"so it was not read; run `keylatch doctor --fix` from Terminal at the Mac"
)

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
	protected, err := openPasswordPromptStore()
	if err != nil {
		return nil
	}
	return &osIdentityStore{
		store:     protected,
		name:      "macos-keychain",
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

func (s *osIdentityStore) Load(account string) ([]byte, error) {
	if err := validAccount(account); err != nil {
		return nil, err
	}
	heldIdentities.Lock()
	defer heldIdentities.Unlock()
	if s.prompting {
		if held, ok := heldIdentities.byAccount[account]; ok {
			return slices.Clone(held), nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), identityStoreTimeout)
	defer cancel()
	if s.prompting {
		if err := s.requireProtected(ctx, account); err != nil {
			return nil, err
		}
	}
	text, kept, err := oskeystore.GetOrMigrateKept(ctx, s.store, s.item(account), s.legacies(account)...)
	defer zero(text)
	if kept != nil {
		warnLegacyKept(kept)
	}
	if err != nil {
		if errors.Is(err, oskeystore.ErrNotFound) {
			return nil, ErrIdentityNotFound
		}
		return nil, s.loadError(ctx, account, err)
	}
	identity, err := decodeIdentity(text)
	if err != nil {
		return nil, err
	}
	if s.prompting {
		heldIdentities.byAccount[account] = slices.Clone(identity)
	}
	return identity, nil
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
// asked; the item missing means moving an older copy into it failed, and that copy is still in place.
func (s *osIdentityStore) loadError(ctx context.Context, account string, err error) error {
	if !s.prompting || !errors.Is(err, oskeystore.ErrDenied) {
		return fmt.Errorf("%s: %w", s.name, err)
	}
	msg := msgPasswordNeeded
	if errors.Is(oskeystore.Readable(ctx, s.store, s.item(account)), oskeystore.ErrNotFound) {
		msg = msgNotYetProtected
	}
	return fmt.Errorf("%s: %w: %s", s.name, err, msg)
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
