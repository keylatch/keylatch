package kek

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/oskeystore"
)

// vaultAccountPattern matches the accounts the vault identity uses under the legacy service.
var vaultAccountPattern = regexp.MustCompile(`^vault-[0-9a-f]{16}$`)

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
	text, err := oskeystore.GetOrMigrate(ctx, store, item)
	if errors.Is(err, oskeystore.ErrNotFound) {
		legacy, lerr := legacyFileKEK(ctx, store)
		if lerr != nil {
			return nil, fmt.Errorf("%w: %v", ErrKEKUnavailable, lerr)
		}
		if len(legacy) > 0 {
			text, err = oskeystore.GetOrMigrate(ctx, store, item, legacy...)
		}
	}
	defer zero(text)
	if err != nil {
		return nil, fmt.Errorf("%w: keychain key: %v", ErrKEKUnavailable, err)
	}
	return newKeychainKEK(text)
}

func newKeychainKEK(text []byte) (KEK, error) {
	hexKey := strings.TrimSpace(string(text))
	if len(hexKey) < 64 {
		return nil, fmt.Errorf("%w: keychain key has unexpected length", ErrKEKUnavailable)
	}
	key, err := hex.DecodeString(hexKey[:64])
	if err != nil {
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
	candidates := slices.DeleteFunc(slices.Clone(accounts), func(a string) bool { return a == "" || vaultAccountPattern.MatchString(a) })
	switch len(candidates) {
	case 0:
		return nil, nil
	case 1:
		return []oskeystore.Legacy{{Store: store, Item: oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: candidates[0]}}}, nil
	}
	return nil, errors.New("several old keychain keys exist; run 'keylatch doctor --fix' to choose")
}

// MigrateLegacyKeychain moves every item older releases left under the legacy vault key service:
// vault identities to the identity service after one confirmation, the file key to its own item.
// It reports how many items now live under the current names; a failure on one item does not stop the rest.
func MigrateLegacyKeychain(ctx context.Context, s oskeystore.Store) (moved int, err error) {
	accounts, err := s.List(ctx, oskeystore.LegacyServiceVaultKEK)
	if err != nil {
		return 0, err
	}
	var errs []error
	var fileKeys []string
	confirmed := false
	for _, a := range accounts {
		switch {
		case a == "":
		case vaultAccountPattern.MatchString(a):
			if !confirmed {
				if err := vaultIdentityConfirm(ctx, a); err != nil {
					return moved, errors.Join(append(errs, err)...)
				}
				confirmed = true
			}
			n, err := moveLegacy(ctx, s, oskeystore.Item{Service: oskeystore.ServiceVaultIdentity, Account: a}, a)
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
		n, err := moveLegacy(ctx, s, oskeystore.Item{Service: oskeystore.ServiceFileKEK, Account: oskeystore.FileKEKAccount}, fileKeys[0])
		moved += n
		if err != nil {
			errs = append(errs, err)
		}
	case len(fileKeys) > 1:
		errs = append(errs, errors.New("several old keychain keys exist and none is a vault identity; keep one and remove the others in Keychain Access"))
	}
	return moved, errors.Join(errs...)
}

// moveLegacy moves one legacy item to target. When the target already exists the legacy copy is only
// removed if it holds the same value, so a newer value is never overwritten.
func moveLegacy(ctx context.Context, s oskeystore.Store, target oskeystore.Item, account string) (int, error) {
	from := oskeystore.Legacy{Store: s, Item: oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: account}}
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
	old, err := s.Get(ctx, from.Item.Service, account)
	if err != nil {
		return 0, fmt.Errorf("read old keychain item %q: %w", account, err)
	}
	defer zero(old)
	if subtle.ConstantTimeCompare(have, old) != 1 {
		return 0, fmt.Errorf("old keychain item %q differs from the current one; kept", account)
	}
	if err := s.Delete(ctx, from.Item.Service, account); err != nil {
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

// Replaced in tests.
var vaultIdentityConfirm = confirmVaultIdentity
