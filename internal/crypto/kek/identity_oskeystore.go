package kek

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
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
	msgNotYetProtected = "the vault identity is not yet protected by macOS; run any keylatch command once at the Mac, " +
		"or `keylatch doctor --fix` from Terminal there"
)

// osIdentityStore keeps the vault identity as one OS keychain item per account,
// stored as the hex text earlier releases wrote.
type osIdentityStore struct {
	store   oskeystore.Store
	name    string
	service string
	// legacy lists the items older releases kept this account in.
	legacy func(account string) []oskeystore.Legacy
	// prompting: every read of store asks for a password, so a value read is kept for the process
	// and a denied read gets a message that says what to do.
	prompting bool

	mu    sync.Mutex
	cache map[string][]byte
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
		cache:     map[string][]byte{},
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
	// Held across the read so concurrent loads share one prompt.
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, ok := s.cache[account]; ok {
		return slices.Clone(held), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), identityStoreTimeout)
	defer cancel()
	text, err := oskeystore.GetOrMigrate(ctx, s.store, s.item(account), s.legacies(account)...)
	defer zero(text)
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
		s.cache[account] = slices.Clone(identity)
	}
	return identity, nil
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
	text := []byte(hex.EncodeToString(identity))
	defer zero(text)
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
	s.mu.Lock()
	zero(s.cache[account])
	delete(s.cache, account)
	s.mu.Unlock()
	if !found {
		return ErrIdentityNotFound
	}
	return nil
}
