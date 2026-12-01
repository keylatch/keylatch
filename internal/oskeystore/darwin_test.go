//go:build darwin && cgo

package oskeystore_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

// The tests create a keychain file of their own; they never read or write the login keychain.
func openThrowaway(t *testing.T) (oskeystore.Store, string) {
	t.Helper()
	if os.Getenv("KEYLATCH_TEST_MACOS_KEYCHAIN") != "1" {
		t.Skip("set KEYLATCH_TEST_MACOS_KEYCHAIN=1 to run against a throwaway macOS keychain")
	}
	path := filepath.Join(t.TempDir(), "keylatch-test.keychain-db")
	store, cleanup, err := oskeystore.NewTestKeychain(path)
	require.NoError(t, err)
	t.Cleanup(cleanup)
	return store, path
}

func TestMacOSKeychainContract(t *testing.T) {
	oskeystoretest.RunContract(t, func(t *testing.T) oskeystore.Store {
		s, _ := openThrowaway(t)
		return s
	}, oskeystoretest.ContractOptions{})
}

func TestMacOSKeychainStoresOneMebibyte(t *testing.T) {
	s, _ := openThrowaway(t)
	want := bytes.Repeat([]byte{0xa5}, 1<<20)
	require.NoError(t, s.Set(context.Background(), "dev.keylatch.test", "big", want))
	got, err := s.Get(context.Background(), "dev.keylatch.test", "big")
	require.NoError(t, err)
	require.True(t, bytes.Equal(want, got))
}

func TestMacOSKeychainReadableIsSilentForOwnItems(t *testing.T) {
	s, _ := openThrowaway(t)
	ctx := context.Background()
	it := oskeystore.Item{Service: "dev.keylatch.test", Account: "own"}
	require.ErrorIs(t, oskeystore.Readable(ctx, s, it), oskeystore.ErrNotFound)
	require.NoError(t, s.Set(ctx, it.Service, it.Account, []byte("v")))
	require.NoError(t, oskeystore.Readable(ctx, s, it))
}

func TestMacOSKeychainForeignBinaryIsDeniedWithoutAPrompt(t *testing.T) {
	s, path := openThrowaway(t)
	ctx := context.Background()
	require.NoError(t, s.Set(ctx, "dev.keylatch.test", "guarded", []byte("v")))

	bin := filepath.Join(t.TempDir(), "foreignreader")
	build := exec.Command("go", "build", "-o", bin, "./testdata/foreignreader")
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))

	out, err = exec.Command(bin, path, "dev.keylatch.test", "guarded").Output()
	require.NoError(t, err)
	status, err := strconv.Atoi(strings.TrimSpace(string(out)))
	require.NoError(t, err)
	// errSecInteractionNotAllowed: the item's access list does not trust this binary and the prompt was refused.
	require.Equal(t, -25308, status)
}

func TestMacOSDataProtectionLegacyReadsAsAbsent(t *testing.T) {
	if os.Getenv("KEYLATCH_TEST_MACOS_KEYCHAIN") != "1" {
		t.Skip("set KEYLATCH_TEST_MACOS_KEYCHAIN=1 to run against macOS")
	}
	_, err := oskeystore.DataProtectionLegacy().Get(context.Background(), oskeystore.LegacyServiceVaultKEK, "vault-0000000000000000")
	require.ErrorIs(t, err, oskeystore.ErrNotFound)
}

func TestMacOSCodeSigningOfATestBinary(t *testing.T) {
	// Go's linker ad-hoc signs arm64 binaries; amd64 test binaries are unsigned.
	require.Contains(t, []oskeystore.SigningKind{oskeystore.SigningAdHoc, oskeystore.SigningUnsigned}, oskeystore.CodeSigning().Kind)
}

// Nothing here answers a prompt: a read that would ask fails instead, so the tests run unattended.
func TestMacOSPasswordPromptItemIsDeniedToItsCreator(t *testing.T) {
	plain, _ := openThrowaway(t)
	s := oskeystore.PromptStoreOn(plain)
	ctx := context.Background()
	it := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	require.NoError(t, s.Set(ctx, it.Service, it.Account, []byte("v")))
	require.ErrorIs(t, oskeystore.Readable(ctx, s, it), oskeystore.ErrDenied)
	accounts, err := s.List(ctx, it.Service)
	require.NoError(t, err)
	require.Equal(t, []string{it.Account}, accounts)
}

func TestMacOSProtectionOfSeparatesProtectedFromPlainItems(t *testing.T) {
	plain, _ := openThrowaway(t)
	s := oskeystore.PromptStoreOn(plain)
	ctx := context.Background()
	protected := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	open := oskeystore.Item{Service: "dev.keylatch.test", Account: "plain"}
	require.NoError(t, s.Set(ctx, protected.Service, protected.Account, []byte("v")))
	require.NoError(t, plain.Set(ctx, open.Service, open.Account, []byte("v")))

	got, err := oskeystore.ProtectionOf(ctx, s, protected)
	require.NoError(t, err)
	require.Equal(t, oskeystore.ProtectionPasswordOnRead, got)
	got, err = oskeystore.ProtectionOf(ctx, s, open)
	require.NoError(t, err)
	require.Equal(t, oskeystore.ProtectionDefault, got)
	_, err = oskeystore.ProtectionOf(ctx, s, oskeystore.Item{Service: "dev.keylatch.test", Account: "none"})
	require.ErrorIs(t, err, oskeystore.ErrNotFound)
}

func TestMacOSPasswordPromptSetReplacesAPlainItem(t *testing.T) {
	plain, _ := openThrowaway(t)
	s := oskeystore.PromptStoreOn(plain)
	ctx := context.Background()
	it := oskeystore.Item{Service: "dev.keylatch.test", Account: "swap"}
	require.NoError(t, plain.Set(ctx, it.Service, it.Account, []byte("old")))
	require.NoError(t, oskeystore.Readable(ctx, plain, it))

	require.NoError(t, s.Set(ctx, it.Service, it.Account, []byte("new")))
	got, err := oskeystore.ProtectionOf(ctx, s, it)
	require.NoError(t, err)
	require.Equal(t, oskeystore.ProtectionPasswordOnRead, got)
	require.ErrorIs(t, oskeystore.Readable(ctx, plain, it), oskeystore.ErrDenied)
}
