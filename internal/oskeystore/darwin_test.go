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
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

// No test of this package may wait on a dialog: a call that would prompt fails with errSecInteractionNotAllowed.
func init() {
	if os.Getenv("KEYLATCH_TEST_MACOS_KEYCHAIN") == "1" && os.Getenv("KEYLATCH_TEST_MACOS_INTERACTIVE") != "1" {
		if err := oskeystore.DisableUserInteraction(); err != nil {
			panic(err)
		}
	}
}

// runChild runs a helper process for at most a minute; a child that outlives it was waiting on a prompt.
func runChild(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		t.Fatalf("%s did not finish within a minute: a keychain prompt was probably waiting", filepath.Base(name))
	}
	require.NoError(t, err, string(out))
	return out
}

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
	require.False(t, oskeystore.UsesDefaultKeychain(store), "the test store must never be the runner's login keychain")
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

// foreignStatus runs testdata/foreignreader, a binary no access list trusts, and returns the OSStatus it printed.
func foreignStatus(t *testing.T, mode, keychain string, it oskeystore.Item) int {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "foreignreader")
	runChild(t, "go", "build", "-o", bin, "./testdata/foreignreader")
	out := runChild(t, bin, mode, keychain, it.Service, it.Account)
	status, err := strconv.Atoi(strings.TrimSpace(string(out)))
	require.NoError(t, err)
	return status
}

func TestMacOSKeychainForeignBinaryIsDeniedWithoutAPrompt(t *testing.T) {
	s, path := openThrowaway(t)
	ctx := context.Background()
	it := oskeystore.Item{Service: "dev.keylatch.test", Account: "guarded"}
	require.NoError(t, s.Set(ctx, it.Service, it.Account, []byte("v")))
	// errSecInteractionNotAllowed: the item's access list does not trust this binary and the prompt was refused.
	// That kSecUseAuthenticationUIFail applies to file-based items is unverified; this is the check.
	require.Equal(t, -25308, foreignStatus(t, "read", path, it))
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
	require.False(t, oskeystore.UsesDefaultKeychain(s))
	ctx := context.Background()
	it := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	require.NoError(t, s.Set(ctx, it.Service, it.Account, []byte("v")))
	require.ErrorIs(t, oskeystore.Readable(ctx, s, it), oskeystore.ErrDenied)
	accounts, err := s.List(ctx, it.Service)
	require.NoError(t, err)
	require.Equal(t, []string{it.Account}, accounts)
}

// This is the first check to run on a Mac: whether an entry created with an empty application list reads
// back as an empty array (password-on-read) or as NULL (which reads as any application, so weakened) is
// unverified, and so is the Protection of a plain item.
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

func TestMacOSPasswordPromptSetNeverOverwritesAnItem(t *testing.T) {
	plain, _ := openThrowaway(t)
	s := oskeystore.PromptStoreOn(plain)
	ctx := context.Background()
	it := oskeystore.Item{Service: "dev.keylatch.test", Account: "swap"}
	require.NoError(t, plain.Set(ctx, it.Service, it.Account, []byte("old")))

	require.ErrorIs(t, s.Set(ctx, it.Service, it.Account, []byte("new")), oskeystore.ErrExists)
	got, err := plain.Get(ctx, it.Service, it.Account)
	require.NoError(t, err)
	require.Equal(t, []byte("old"), got)

}

// Reown reads the new item back, which is a password prompt: a person at a Mac runs this one with
// KEYLATCH_TEST_MACOS_INTERACTIVE=1 and types the keychain password of the throwaway keychain.
func TestMacOSReownMakesAnItemPasswordOnReadInteractive(t *testing.T) {
	if os.Getenv("KEYLATCH_TEST_MACOS_INTERACTIVE") != "1" {
		t.Skip("set KEYLATCH_TEST_MACOS_INTERACTIVE=1 and KEYLATCH_TEST_MACOS_KEYCHAIN=1 at a Mac to answer the prompt")
	}
	plain, _ := openThrowaway(t)
	s := oskeystore.PromptStoreOn(plain)
	ctx := context.Background()
	it := oskeystore.Item{Service: "dev.keylatch.test", Account: "swap"}
	require.NoError(t, plain.Set(ctx, it.Service, it.Account, []byte("old")))

	// Re-creating through the staging copy is how an item changes its access list.
	require.NoError(t, oskeystore.Reown(ctx, s, it))
	pr, err := oskeystore.ProtectionOf(ctx, s, it)
	require.NoError(t, err)
	require.Equal(t, oskeystore.ProtectionPasswordOnRead, pr)
	require.ErrorIs(t, oskeystore.Readable(ctx, plain, it), oskeystore.ErrDenied)
}

func TestMacOSPlainStoreNeverCreatesTheProtectedIdentity(t *testing.T) {
	plain, _ := openThrowaway(t)
	ctx := context.Background()
	it := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	require.Error(t, plain.Set(ctx, it.Service, it.Account, []byte("v")))
	accounts, err := plain.List(ctx, it.Service)
	require.NoError(t, err)
	require.Empty(t, accounts)
}

// The foreign-process tests state what the macOS access list is expected to do; each expectation is
// unverified until it runs on a Mac, and a failure is a finding, not a flaky test.
func TestMacOSForeignBinaryCannotReadOrReopenTheProtectedItem(t *testing.T) {
	plain, path := openThrowaway(t)
	s := oskeystore.PromptStoreOn(plain)
	ctx := context.Background()
	it := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	require.NoError(t, s.Set(ctx, it.Service, it.Account, []byte("v")))

	require.Equal(t, -25308, foreignStatus(t, "read", path, it))
	require.NotEqual(t, 0, foreignStatus(t, "open-access", path, it), "a foreign process rewrote the access list")
	pr, err := oskeystore.ProtectionOf(ctx, s, it)
	require.NoError(t, err)
	require.Equal(t, oskeystore.ProtectionPasswordOnRead, pr)
}

// Delete is not guarded by the password, so a foreign process may remove the item (the vault then reports
// the identity as missing: a denial of service, not a disclosure). Whatever the status, no foreign
// process may leave behind an item that reads as password-on-read, or one that reads without a prompt
// under the protected service.
func TestMacOSForeignDeleteAndPlantedItemAreNeverTrusted(t *testing.T) {
	plain, path := openThrowaway(t)
	s := oskeystore.PromptStoreOn(plain)
	ctx := context.Background()
	it := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	require.NoError(t, s.Set(ctx, it.Service, it.Account, []byte("v")))

	status := foreignStatus(t, "delete", path, it)
	t.Logf("foreign delete of the protected item: OSStatus %d", status)
	if status == 0 {
		require.ErrorIs(t, oskeystore.Readable(ctx, plain, it), oskeystore.ErrNotFound)
	} else {
		require.ErrorIs(t, oskeystore.Readable(ctx, plain, it), oskeystore.ErrDenied)
		// Clear the way for the planting check; deleting our own item may itself be refused without a prompt.
		if err := s.Delete(ctx, it.Service, it.Account); err != nil {
			t.Skipf("cannot remove the protected item without a prompt: %v", err)
		}
	}

	require.Equal(t, 0, foreignStatus(t, "add", path, it), "a foreign process could not plant an item")
	pr, err := oskeystore.ProtectionOf(ctx, s, it)
	require.NoError(t, err)
	require.NotEqual(t, oskeystore.ProtectionPasswordOnRead, pr, "a planted item must not look protected")
}

// Without a GUI session every call of the password-on-read store fails before the keychain is asked, so
// nothing can wait on a dialog; the item stays untouched.
func TestMacOSPasswordPromptStoreFailsFastWithoutAGUISession(t *testing.T) {
	plain, _ := openThrowaway(t)
	ctx := context.Background()
	it := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	require.NoError(t, oskeystore.PromptStoreOn(plain).Set(ctx, it.Service, it.Account, []byte("v")))
	s := oskeystore.PromptStoreWithoutGUI(plain)

	_, err := s.Get(ctx, it.Service, it.Account)
	require.ErrorIs(t, err, oskeystore.ErrDenied)
	require.Contains(t, err.Error(), "not over SSH")
	require.ErrorIs(t, s.Set(ctx, it.Service, "vault-1111111111111111", []byte("v")), oskeystore.ErrDenied)
	require.ErrorIs(t, s.Delete(ctx, it.Service, it.Account), oskeystore.ErrDenied)

	accounts, err := s.List(ctx, it.Service)
	require.NoError(t, err)
	require.Equal(t, []string{it.Account}, accounts, "the item was not changed and no second item was written")
}

// The runner's answer is only logged: whether a hosted macOS runner has a GUI session is unverified.
func TestMacOSSessionGUIAnswerIsReadable(t *testing.T) {
	if os.Getenv("KEYLATCH_TEST_MACOS_KEYCHAIN") != "1" {
		t.Skip("set KEYLATCH_TEST_MACOS_KEYCHAIN=1 to run against macOS")
	}
	t.Logf("session has graphic access: %v", oskeystore.SessionHasGUI())
}
