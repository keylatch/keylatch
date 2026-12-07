//go:build linux || freebsd || openbsd || netbsd

package oskeystore

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeService is an in-process Secret Service: it speaks the encrypted
// session, keeps items by attributes and can hold its collection locked
// behind a prompt.
type fakeService struct {
	key        []byte
	items      map[dbus.ObjectPath]fakeItem
	locked     bool
	prompted   bool
	dismiss    bool
	closed     int
	sawPlain   bool
	badSrvKey  bool
	nextItem   int
	collection dbus.ObjectPath
}

type fakeItem struct {
	attrs  map[string]string
	secret []byte
	locked bool
}

func newFakeService() *fakeService {
	return &fakeService{items: map[dbus.ObjectPath]fakeItem{}, collection: "/org/freedesktop/secrets/collection/login"}
}

func (f *fakeService) store() *secretServiceStore {
	return &secretServiceStore{connect: func(context.Context) (secretBus, error) { return f, nil }}
}

func (f *fakeService) close() {}

func (f *fakeService) session() *secretSession { return &secretSession{key: f.key} }

func (f *fakeService) call(_ context.Context, path dbus.ObjectPath, method string, args ...any) ([]any, error) {
	switch method {
	case serviceIface + ".OpenSession":
		if args[0] != dhAlgorithm {
			return nil, errors.New("unsupported algorithm")
		}
		clientPub := args[1].(dbus.Variant).Value().([]byte)
		priv, _ := rand.Int(rand.Reader, new(big.Int).Sub(oakleyGroup2, big.NewInt(3)))
		priv.Add(priv, big.NewInt(2))
		var err error
		if f.key, err = deriveSessionKey(priv, clientPub); err != nil {
			return nil, err
		}
		pub := new(big.Int).Exp(big.NewInt(2), priv, oakleyGroup2).FillBytes(make([]byte, dhPrimeBytes))
		if f.badSrvKey {
			pub = []byte{1}
		}
		return []any{dbus.MakeVariant(pub), dbus.ObjectPath("/session/1")}, nil
	case sessionIface + ".Close":
		f.closed++
		return nil, nil
	case serviceIface + ".ReadAlias":
		return []any{f.collection}, nil
	case serviceIface + ".Unlock":
		paths := args[0].([]dbus.ObjectPath)
		if f.locked {
			return []any{[]dbus.ObjectPath{}, dbus.ObjectPath("/prompt/1")}, nil
		}
		return []any{paths, noPrompt}, nil
	case serviceIface + ".SearchItems":
		want := args[0].(map[string]string)
		unlocked, locked := []dbus.ObjectPath{}, []dbus.ObjectPath{}
		for p, it := range f.items {
			if !matches(it.attrs, want) {
				continue
			}
			if it.locked && f.locked {
				locked = append(locked, p)
			} else {
				unlocked = append(unlocked, p)
			}
		}
		return []any{unlocked, locked}, nil
	case collectionIface + ".CreateItem":
		props := args[0].(map[string]dbus.Variant)
		sv := args[1].(secretValue)
		plain, err := f.session().open(sv)
		if err != nil {
			return nil, err
		}
		if bytes.Contains(sv.Value, plain) {
			f.sawPlain = true
		}
		attrs := props[itemIface+".Attributes"].Value().(map[string]string)
		for p, it := range f.items {
			if args[2] == true && matches(it.attrs, attrs) {
				delete(f.items, p)
			}
		}
		f.nextItem++
		p := dbus.ObjectPath("/item/" + string(rune('a'+f.nextItem)))
		f.items[p] = fakeItem{attrs: attrs, secret: plain, locked: f.locked}
		return []any{p, noPrompt}, nil
	case itemIface + ".GetSecret":
		it := f.items[path]
		sv, err := f.session().seal(it.secret)
		return []any{sv}, err
	case "org.freedesktop.DBus.Properties.Get":
		it, ok := f.items[path]
		if !ok || args[0] != itemIface || args[1] != "Attributes" {
			return nil, errors.New("unexpected property read")
		}
		return []any{dbus.MakeVariant(it.attrs)}, nil
	case itemIface + ".Delete":
		delete(f.items, path)
		return []any{noPrompt}, nil
	}
	return nil, errors.New("unexpected call " + method)
}

func (f *fakeService) prompt(context.Context, dbus.ObjectPath) (bool, error) {
	f.prompted = true
	if f.dismiss {
		return true, nil
	}
	f.locked = false
	return false, nil
}

func matches(have, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func val(b byte) []byte { return bytes.Repeat([]byte{b}, 64) }

var ctx = context.Background()

func TestSecretService_RoundTripUsesTheEncryptedSession(t *testing.T) {
	f := newFakeService()
	s := f.store()

	require.NoError(t, s.Set(ctx, ServiceVaultIdentity, "vault-01", val(0xab)))
	assert.False(t, f.sawPlain, "the secret crossed the bus in the clear")
	got, err := s.Get(ctx, ServiceVaultIdentity, "vault-01")
	require.NoError(t, err)
	assert.Equal(t, val(0xab), got)
	assert.Equal(t, 2, f.closed, "every operation closes its session")

	require.NoError(t, s.Set(ctx, ServiceVaultIdentity, "vault-01", val(0xcd)))
	got, err = s.Get(ctx, ServiceVaultIdentity, "vault-01")
	require.NoError(t, err)
	assert.Equal(t, val(0xcd), got)
	assert.Len(t, f.items, 1, "Set replaces the item")

	require.NoError(t, s.Delete(ctx, ServiceVaultIdentity, "vault-01"))
	_, err = s.Get(ctx, ServiceVaultIdentity, "vault-01")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, s.Delete(ctx, ServiceVaultIdentity, "vault-01"), ErrNotFound)
}

func TestSecretService_ItemAttributesMatchEarlierInstalls(t *testing.T) {
	f := newFakeService()
	s := f.store()
	require.NoError(t, s.Set(ctx, ServiceVaultIdentity, "vault-01", val(1)))
	require.NoError(t, s.Set(ctx, ServiceSecret, "a/b", val(2)))
	require.NoError(t, s.Set(ctx, "other.service", "x", val(3)))
	var seen []map[string]string
	for _, it := range f.items {
		seen = append(seen, it.attrs)
		if it.attrs["account"] == "vault-01" {
			assert.Equal(t, val(1), it.secret, "the secret is stored as given")
		}
	}
	assert.ElementsMatch(t, []map[string]string{
		{"application": "keylatch", "purpose": "kek", "account": "vault-01"},
		{"application": "keylatch", "purpose": "secret", "account": "a/b"},
		{"application": "keylatch", "purpose": "other.service", "account": "x"},
	}, seen)
}

func TestSecretService_ReadsItemsEarlierReleasesWrote(t *testing.T) {
	f := newFakeService()
	f.items["/item/old"] = fakeItem{
		attrs:  map[string]string{"application": "keylatch", "purpose": "kek", "account": "vault-01"},
		secret: []byte("00ff"),
	}
	got, err := f.store().Get(ctx, ServiceVaultIdentity, "vault-01")
	require.NoError(t, err)
	assert.Equal(t, "00ff", string(got))
}

func TestSecretService_ListIsSortedScopedAndNeverPrompts(t *testing.T) {
	f := newFakeService()
	s := f.store()
	for _, a := range []string{"b", "a", "c"} {
		require.NoError(t, s.Set(ctx, ServiceSecret, a, val(1)))
	}
	require.NoError(t, s.Set(ctx, ServiceFileKEK, "default", val(2)))

	f.locked = true
	for k, it := range f.items {
		it.locked = true
		f.items[k] = it
	}
	got, err := s.List(ctx, ServiceSecret)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b", "c"}, got)
	assert.False(t, f.prompted, "List must not unlock or prompt")

	none, err := s.List(ctx, ServiceGatewayCredential)
	require.NoError(t, err)
	assert.Empty(t, none)
}

func TestSecretService_LockedCollectionAsksTheUser(t *testing.T) {
	f := newFakeService()
	s := f.store()
	require.NoError(t, s.Set(ctx, ServiceVaultIdentity, "vault-01", val(7)))

	f.locked = true
	for k, it := range f.items {
		it.locked = true
		f.items[k] = it
	}
	got, err := s.Get(ctx, ServiceVaultIdentity, "vault-01")
	require.NoError(t, err)
	assert.Equal(t, val(7), got)
	assert.True(t, f.prompted)

	f.locked, f.prompted, f.dismiss = true, false, true
	_, err = s.Get(ctx, ServiceVaultIdentity, "vault-01")
	require.ErrorContains(t, err, "dismissed")
	require.ErrorIs(t, err, ErrDenied)
	require.ErrorIs(t, s.Set(ctx, ServiceVaultIdentity, "vault-02", val(8)), ErrDenied)
}

func TestSecretService_RefusesBadServerKey(t *testing.T) {
	f := newFakeService()
	f.badSrvKey = true
	require.ErrorContains(t, f.store().Set(ctx, ServiceSecret, "a", val(1)), "out of range")
}

func TestSecretService_RejectsInvalidNames(t *testing.T) {
	f := newFakeService()
	s := f.store()
	require.Error(t, s.Set(ctx, ServiceSecret, "a\x00b", val(1)))
	_, err := s.Get(ctx, ServiceSecret, "")
	require.Error(t, err)
	require.Error(t, s.Delete(ctx, "", "a"))
	_, err = s.List(ctx, "")
	require.Error(t, err)
	assert.Zero(t, f.nextItem)
}

func TestSecretService_ListRejectsMalformedAttributes(t *testing.T) {
	f := newFakeService()
	require.NoError(t, f.store().Set(ctx, ServiceSecret, "a", val(1)))
	s := &secretServiceStore{connect: func(context.Context) (secretBus, error) {
		return malformedService{f, "org.freedesktop.DBus.Properties.Get", []any{dbus.MakeVariant("nope")}}, nil
	}}
	_, err := s.List(ctx, ServiceSecret)
	require.ErrorContains(t, err, "malformed")
}

type failingService struct {
	*fakeService
	method string
}

func (f failingService) call(ctx context.Context, p dbus.ObjectPath, method string, args ...any) ([]any, error) {
	if method == f.method {
		return nil, errors.New("bus refused " + method)
	}
	return f.fakeService.call(ctx, p, method, args...)
}

func TestSecretService_EveryStepReportsItsFailure(t *testing.T) {
	for _, tc := range []struct {
		method string
		op     string
	}{
		{serviceIface + ".OpenSession", "get"},
		{serviceIface + ".ReadAlias", "set"},
		{serviceIface + ".Unlock", "set"},
		{serviceIface + ".SearchItems", "get"},
		{serviceIface + ".SearchItems", "list"},
		{collectionIface + ".CreateItem", "set"},
		{itemIface + ".GetSecret", "get"},
		{"org.freedesktop.DBus.Properties.Get", "list"},
		{itemIface + ".Delete", "delete"},
	} {
		t.Run(tc.method+"/"+tc.op, func(t *testing.T) {
			base := newFakeService()
			require.NoError(t, base.store().Set(ctx, ServiceSecret, "a", val(1)))
			s := &secretServiceStore{connect: func(context.Context) (secretBus, error) { return failingService{base, tc.method}, nil }}
			var err error
			switch tc.op {
			case "set":
				err = s.Set(ctx, ServiceSecret, "b", val(2))
			case "get":
				_, err = s.Get(ctx, ServiceSecret, "a")
			case "list":
				_, err = s.List(ctx, ServiceSecret)
			case "delete":
				err = s.Delete(ctx, ServiceSecret, "a")
			}
			require.ErrorContains(t, err, "bus refused "+tc.method)
		})
	}
}

func TestSecretService_ConnectionFailureIsUnavailable(t *testing.T) {
	s := &secretServiceStore{connect: func(context.Context) (secretBus, error) { return nil, errors.New("no bus") }}
	_, err := s.Get(ctx, ServiceSecret, "a")
	var u *UnavailableError
	require.ErrorAs(t, err, &u)
	require.ErrorIs(t, err, ErrUnavailable)
	require.ErrorContains(t, err, "no bus")
}

type closingService struct {
	*fakeService
	key        []byte
	bounded    bool
	keyCleared bool
	disconnect bool
}

func (f *closingService) call(ctx context.Context, p dbus.ObjectPath, method string, args ...any) ([]any, error) {
	if method == sessionIface+".Close" {
		_, f.bounded = ctx.Deadline()
		f.keyCleared = bytes.Equal(f.key, make([]byte, len(f.key)))
		return nil, errors.New("service unavailable during close")
	}
	return f.fakeService.call(ctx, p, method, args...)
}

func (f *closingService) close() { f.disconnect = true }

func TestSecretService_CloseClearsKeyBeforeBoundedCleanup(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 16)
	bus := &closingService{fakeService: newFakeService(), key: key}
	ss := &secretSession{bus: bus, path: "/session/1", key: key}
	ss.close()
	assert.True(t, bus.bounded, "session cleanup must have a deadline")
	assert.True(t, bus.keyCleared, "erase the key before contacting the service")
	assert.True(t, bus.disconnect, "disconnect even when session cleanup fails")
}

func TestSecretService_TransportPrimeIsASafePrime(t *testing.T) {
	require.Equal(t, dhPrimeBytes*8, oakleyGroup2.BitLen())
	assert.True(t, oakleyGroup2.ProbablyPrime(20))
	q := new(big.Int).Rsh(new(big.Int).Sub(oakleyGroup2, big.NewInt(1)), 1)
	assert.True(t, q.ProbablyPrime(20))
}

func TestSecretService_SealRejectsTruncatedSecrets(t *testing.T) {
	ss := &secretSession{key: bytes.Repeat([]byte{1}, 16)}
	sv, err := ss.seal([]byte("abc"))
	require.NoError(t, err)
	plain, err := ss.open(sv)
	require.NoError(t, err)
	assert.Equal(t, "abc", string(plain))

	sv.Value = sv.Value[:len(sv.Value)-1]
	_, err = ss.open(sv)
	require.Error(t, err)
	sv.Value = nil
	_, err = ss.open(sv)
	require.Error(t, err)
}

type malformedService struct {
	*fakeService
	method string
	body   []any
}

func (f malformedService) call(ctx context.Context, p dbus.ObjectPath, method string, args ...any) ([]any, error) {
	if method == f.method {
		return f.body, nil
	}
	return f.fakeService.call(ctx, p, method, args...)
}

func TestSecretService_RejectsMalformedReplies(t *testing.T) {
	for _, method := range []string{
		serviceIface + ".OpenSession", serviceIface + ".ReadAlias", serviceIface + ".Unlock",
		serviceIface + ".SearchItems", collectionIface + ".CreateItem", itemIface + ".GetSecret", itemIface + ".Delete",
	} {
		t.Run(method, func(t *testing.T) {
			base := newFakeService()
			require.NoError(t, base.store().Set(ctx, ServiceSecret, "a", val(1)))
			s := &secretServiceStore{connect: func(context.Context) (secretBus, error) {
				return malformedService{base, method, []any{42}}, nil
			}}
			var err error
			switch method {
			case serviceIface + ".ReadAlias", serviceIface + ".Unlock", collectionIface + ".CreateItem":
				err = s.Set(ctx, ServiceSecret, "b", val(2))
			case itemIface + ".Delete":
				err = s.Delete(ctx, ServiceSecret, "a")
			default:
				_, err = s.Get(ctx, ServiceSecret, "a")
			}
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrNotFound)
		})
	}
	base := newFakeService()
	s := &secretServiceStore{connect: func(context.Context) (secretBus, error) {
		return malformedService{base, serviceIface + ".OpenSession", []any{dbus.MakeVariant("not a public key"), dbus.ObjectPath("/session/1")}}, nil
	}}
	_, err := s.Get(ctx, ServiceSecret, "a")
	require.ErrorContains(t, err, "no public key")
}

func TestSecretService_RejectsInvalidKeyAndPadding(t *testing.T) {
	ss := &secretSession{key: bytes.Repeat([]byte{1}, 16)}
	sv, err := ss.seal([]byte("abc"))
	require.NoError(t, err)
	sv.Parameters[len(sv.Parameters)-1] ^= 1
	_, err = ss.open(sv)
	require.ErrorContains(t, err, "malformed")
	ss.key = []byte{1}
	_, err = ss.open(sv)
	require.Error(t, err)
	_, err = ss.seal([]byte("abc"))
	require.Error(t, err)
}

func TestSessionBusConfigured(t *testing.T) {
	dir := t.TempDir()
	lookup := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	assert.True(t, sessionBusConfigured(lookup(map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/x"})))
	assert.False(t, sessionBusConfigured(lookup(map[string]string{"XDG_RUNTIME_DIR": dir})))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "bus"), nil, 0o600))
	assert.True(t, sessionBusConfigured(lookup(map[string]string{"XDG_RUNTIME_DIR": dir})))
	assert.False(t, sessionBusConfigured(lookup(nil)))
}

func TestPlatformDefaultNeedsASessionBus(t *testing.T) {
	AllowOSKeystore(t)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	_, err := Default()
	var u *UnavailableError
	require.ErrorAs(t, err, &u)
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Contains(t, u.Reason, "no D-Bus session bus")

	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
	store, err := Default()
	require.NoError(t, err)
	assert.Equal(t, "secret-service", store.Name())
}

func TestPurposeMappingIsStable(t *testing.T) {
	got := []string{purposeFor(ServiceVaultIdentity), purposeFor(ServiceSecret), purposeFor(ServiceFileKEK), purposeFor(ServiceGatewayCredential), purposeFor("x")}
	assert.True(t, slices.Equal(got, []string{"kek", "secret", "file-kek", "gateway-credential", "x"}))
}

// A value larger than the store takes is refused before it is sealed or sent.
func TestSecretService_RefusesAValueLargerThanTheStoreTakes(t *testing.T) {
	f := newFakeService()
	err := f.store().Set(ctx, ServiceVaultIdentity, "vault-01", make([]byte, maxSecretServiceValue+1))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "larger than")
	assert.Empty(t, f.items)
	require.NoError(t, f.store().Set(ctx, ServiceVaultIdentity, "vault-01", make([]byte, maxSecretServiceValue)))
}
