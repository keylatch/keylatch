package kek

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/presence"
)

// openOSKeystore is replaced in tests.
var openOSKeystore = oskeystore.Default

// osIdentityStore keeps the vault identity as one OS keychain item per account,
// stored as the hex text earlier releases wrote.
type osIdentityStore struct {
	store oskeystore.Store
	name  string
	// confirm runs before an identity this process did not store is read.
	confirm func(ctx context.Context, account string) error
	// legacy lists the items older releases kept this account in.
	legacy func(store oskeystore.Store, account string) []oskeystore.Legacy

	mu     sync.Mutex
	stored map[string]bool
}

func newOSIdentityStore(name string, confirm func(context.Context, string) error, legacy func(oskeystore.Store, string) []oskeystore.Legacy) IdentityStore {
	store, err := openOSKeystore()
	if err != nil {
		return nil
	}
	return &osIdentityStore{store: store, name: name, confirm: confirm, legacy: legacy, stored: map[string]bool{}}
}

func (s *osIdentityStore) Name() string { return s.name }

func (s *osIdentityStore) item(account string) oskeystore.Item {
	return oskeystore.Item{Service: oskeystore.ServiceVaultIdentity, Account: account}
}

// confirmVaultIdentity asks for Touch ID or the account password; the keychain itself cannot enforce
// presence on a file-based item, so the check runs here before every read of an identity.
func confirmVaultIdentity(ctx context.Context, account string) error {
	err := presence.Platform(ctx, presence.ActionVaultIdentity, "Use the Keylatch vault identity "+account)
	if errors.Is(err, presence.ErrUnavailable) {
		return errors.New("the vault identity needs Touch ID or the account password in the macOS login session")
	}
	return err
}

// macOSLegacyIdentities lists where earlier releases kept an identity: the login keychain item the
// security tool wrote, then the data protection keychain.
func macOSLegacyIdentities(store oskeystore.Store, account string) []oskeystore.Legacy {
	item := oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: account}
	return []oskeystore.Legacy{{Store: store, Item: item}, {Store: oskeystore.DataProtectionLegacy(), Item: item}}
}

func (s *osIdentityStore) legacies(account string) []oskeystore.Legacy {
	if s.legacy == nil {
		return nil
	}
	return s.legacy(s.store, account)
}

func (s *osIdentityStore) Load(account string) ([]byte, error) {
	if err := validAccount(account); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), identityStoreTimeout)
	defer cancel()
	s.mu.Lock()
	ours := s.stored[account]
	s.mu.Unlock()
	if !ours && s.confirm != nil {
		if err := s.confirm(ctx, account); err != nil {
			return nil, err
		}
	}
	text, err := oskeystore.GetOrMigrate(ctx, s.store, s.item(account), s.legacies(account)...)
	defer zero(text)
	if err != nil {
		if errors.Is(err, oskeystore.ErrNotFound) {
			return nil, ErrIdentityNotFound
		}
		return nil, fmt.Errorf("%s: %w", s.name, err)
	}
	return decodeIdentity(text)
}

func (s *osIdentityStore) Store(account string, identity []byte) error {
	if err := validAccount(account); err != nil {
		return err
	}
	text := []byte(hex.EncodeToString(identity))
	defer zero(text)
	ctx, cancel := context.WithTimeout(context.Background(), identityStoreTimeout)
	defer cancel()
	if err := s.store.Set(ctx, oskeystore.ServiceVaultIdentity, account, text); err != nil {
		return fmt.Errorf("%s: %w", s.name, err)
	}
	s.mu.Lock()
	s.stored[account] = true
	s.mu.Unlock()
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
	if !found {
		return ErrIdentityNotFound
	}
	s.mu.Lock()
	delete(s.stored, account)
	s.mu.Unlock()
	return nil
}
