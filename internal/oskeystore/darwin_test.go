//go:build darwin && cgo && keylatch_mactest

package oskeystore_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

// runChild runs a helper process for at most a minute; a child that outlives it was waiting on a prompt.
func runChild(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	out, finished := runChildWithin(t, time.Minute, name, args...)
	if !finished {
		t.Fatalf("%s did not finish within a minute: a keychain prompt was probably waiting", filepath.Base(name))
	}
	return out
}

// runChildWithin runs a helper process for at most limit and reports whether it finished; one that did not was
// waiting on a prompt and is killed.
func runChildWithin(t *testing.T, limit time.Duration, name string, args ...string) ([]byte, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return out, false
	}
	require.NoError(t, err, string(out))
	return out, true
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

// logACL writes the access list of an item to the test log, so a Protection a Mac disagrees with can be read
// from the CI output.
func logACL(t *testing.T, s oskeystore.Store, it oskeystore.Item) {
	t.Helper()
	report, err := oskeystore.ACLReport(s, it.Service, it.Account)
	if err != nil {
		t.Logf("access list of %s %s: %v", it.Service, it.Account, err)
		return
	}
	t.Logf("access list of %s %s:\n%s", it.Service, it.Account, report)
}

// requireRefused checks a foreign read was refused without a value: errSecInteractionNotAllowed, or the
// errSecAuthFailed a file-based keychain returns to a reader its access list does not trust. Both are ErrDenied.
func requireRefused(t *testing.T, status int) {
	t.Helper()
	require.Contains(t, []int{-25308, -25293}, status, "OSStatus %d", status)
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
	status, finished := foreignStatusWithin(t, time.Minute, mode, keychain, it)
	if !finished {
		t.Fatalf("foreignreader %s did not finish within a minute: a keychain prompt was probably waiting", mode)
	}
	return status
}

// foreignStatusWithin is foreignStatus for a call that may wait on a prompt: it reports whether the reader
// finished within limit, and kills it if not.
func foreignStatusWithin(t *testing.T, limit time.Duration, mode, keychain string, it oskeystore.Item) (int, bool) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "foreignreader")
	runChild(t, "go", "build", "-o", bin, "./testdata/foreignreader")
	out, finished := runChildWithin(t, limit, bin, mode, keychain, it.Service, it.Account)
	if !finished {
		return 0, false
	}
	status, err := strconv.Atoi(strings.TrimSpace(string(out)))
	require.NoError(t, err)
	return status, true
}

func TestMacOSKeychainForeignBinaryIsDeniedWithoutAPrompt(t *testing.T) {
	s, path := openThrowaway(t)
	ctx := context.Background()
	it := oskeystore.Item{Service: "dev.keylatch.test", Account: "guarded"}
	require.NoError(t, s.Set(ctx, it.Service, it.Account, []byte("v")))
	// The item's access list does not trust this binary, and the read fails instead of showing a prompt.
	logACL(t, s, it)
	requireRefused(t, foreignStatus(t, "read", path, it))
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

// The first check to run on a Mac: an entry created with an empty application list reads back as an empty
// array, and its stored prompt selector in the byte-swapped form, which together classify as password-on-read.
func TestMacOSProtectionOfSeparatesProtectedFromPlainItems(t *testing.T) {
	plain, _ := openThrowaway(t)
	s := oskeystore.PromptStoreOn(plain)
	ctx := context.Background()
	protected := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	open := oskeystore.Item{Service: "dev.keylatch.test", Account: "plain"}
	require.NoError(t, s.Set(ctx, protected.Service, protected.Account, []byte("v")))
	require.NoError(t, plain.Set(ctx, open.Service, open.Account, []byte("v")))
	logACL(t, s, protected)
	logACL(t, s, open)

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
	logACL(t, s, it)

	requireRefused(t, foreignStatus(t, "read", path, it))
	// Changing the access list asks for the keychain password even with dialogs switched off, so the reader
	// waits on a dialog nobody answers; either way the list is not rewritten silently.
	if status, finished := foreignStatusWithin(t, 20*time.Second, "open-access", path, it); finished {
		require.NotEqual(t, 0, status, "a foreign process rewrote the access list")
	} else {
		t.Log("the foreign access-list change waited on the keychain password dialog")
	}
	// Right after a reader is killed in that dialog the inspection may fail for a while; once it answers it must
	// report the item as it was.
	var pr oskeystore.Protection
	var err error
	for range 10 {
		if pr, err = oskeystore.ProtectionOf(ctx, s, it); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		t.Logf("inspecting after the foreign change still fails: %v", err)
	} else {
		require.Equal(t, oskeystore.ProtectionPasswordOnRead, pr)
	}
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
	logACL(t, s, it)
	pr, err := oskeystore.ProtectionOf(ctx, s, it)
	require.NoError(t, err)
	require.NotEqual(t, oskeystore.ProtectionPasswordOnRead, pr, "a planted item must not look protected")
}

// Without a GUI session a read of the password-on-read store fails before the keychain is asked, so it cannot wait
// on a dialog. Set never touches an existing item and Delete asks for no password, so both keep working over SSH.
func TestMacOSPasswordPromptStoreReadFailsFastWithoutAGUISession(t *testing.T) {
	plain, _ := openThrowaway(t)
	ctx := context.Background()
	it := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	require.NoError(t, oskeystore.PromptStoreOn(plain).Set(ctx, it.Service, it.Account, []byte("v")))
	s := oskeystore.PromptStoreWithoutGUI(plain)

	_, err := s.Get(ctx, it.Service, it.Account)
	require.ErrorIs(t, err, oskeystore.ErrDenied)
	require.Contains(t, err.Error(), "no GUI session: the vault identity needs the login password, which cannot be asked over SSH; "+oskeystore.VaultIdentitySSHAdvice)

	second := oskeystore.Item{Service: it.Service, Account: "vault-1111111111111111"}
	require.NoError(t, s.Set(ctx, second.Service, second.Account, []byte("v")))
	require.NoError(t, s.Delete(ctx, second.Service, second.Account))
	accounts, err := s.List(ctx, it.Service)
	require.NoError(t, err)
	require.Equal(t, []string{it.Account}, accounts)
}

// This test asserts nothing: it only logs the runner's answer, since whether a hosted runner has a GUI session is unverified.
func TestMacOSSessionGUIAnswerIsReadable(t *testing.T) {
	if os.Getenv("KEYLATCH_TEST_MACOS_KEYCHAIN") != "1" {
		t.Skip("set KEYLATCH_TEST_MACOS_KEYCHAIN=1 to run against macOS")
	}
	t.Logf("session has graphic access: %v", oskeystore.SessionHasGUI())
}

// childKeychainEnv names the throwaway keychain, and childCallEnv the one call, a child of
// TestMacOSNoPromptCallsFailFastWithDialogsAllowed makes.
const (
	childKeychainEnv = "KEYLATCH_TEST_MACOS_CHILD_KEYCHAIN"
	childCallEnv     = "KEYLATCH_TEST_MACOS_CHILD_CALL"
)

// keylatch leaves keychain dialogs allowed, unlike this test process, so its calls that must not prompt
// (existence checks, the access-list inspection, listing) each run in a child process that allows them too. One
// call per child keeps a dialog left open by one call from stalling the next. A call that waited on a dialog
// there would stall keylatch in the background or over SSH.
func TestMacOSNoPromptCallsFailFastWithDialogsAllowed(t *testing.T) {
	if path := os.Getenv(childKeychainEnv); path != "" {
		noPromptCall(t, path, os.Getenv(childCallEnv))
		return
	}
	plain, path := openThrowaway(t)
	s := oskeystore.PromptStoreOn(plain)
	it := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	require.NoError(t, s.Set(context.Background(), it.Service, it.Account, []byte("v")))
	control := oskeystore.Item{Service: "dev.keylatch.test", Account: "control"}
	require.NoError(t, plain.Set(context.Background(), control.Service, control.Account, []byte("v")))

	// The control item trusts the test binary, so it reads without a dialog: if it times out too, the wait is the
	// keychain's, not the protected item's.
	for call, want := range map[string]string{
		"control":    "control: readable",
		"readable":   "readable: denied, dialogs restored",
		"protection": "protection: password-on-read",
		"list":       "list: found",
	} {
		t.Run(call, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMacOSNoPromptCallsFailFastWithDialogsAllowed$", "-test.v")
			cmd.Env = append(os.Environ(), childKeychainEnv+"="+path, childCallEnv+"="+call, "KEYLATCH_TEST_MACOS_DIALOGS=allowed")
			cmd.WaitDelay = 5 * time.Second
			out, err := cmd.CombinedOutput()
			require.NoError(t, ctx.Err(), "the child did not finish: %s", out)
			require.NoError(t, err, string(out))
			require.Contains(t, string(out), want)
		})
	}
}

// noPromptCall makes one call in the child, with dialogs allowed, under a time limit, so a call that waits on a
// dialog reports the deadline instead of hanging the child.
func noPromptCall(t *testing.T, path, call string) {
	plain, release, err := oskeystore.OpenTestKeychain(path)
	require.NoError(t, err)
	defer release()
	s := oskeystore.PromptStoreOn(plain)
	it := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000000"}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var result string
	switch call {
	case "control":
		result = "readable"
		if err := oskeystore.Readable(ctx, plain, oskeystore.Item{Service: "dev.keylatch.test", Account: "control"}); err != nil {
			result = err.Error()
		}
	case "readable":
		err := oskeystore.Readable(ctx, plain, it)
		result = fmt.Sprint(err)
		if errors.Is(err, oskeystore.ErrDenied) {
			result = "denied"
		}
		// The check switches dialogs off for itself only; the read that needs one must still be able to ask.
		if oskeystore.DialogsAllowed() {
			result += ", dialogs restored"
		}
	case "protection":
		p, err := oskeystore.ProtectionOf(ctx, s, it)
		result = string(p)
		if err != nil {
			result = err.Error()
		}
	case "list":
		accounts, err := plain.List(ctx, it.Service)
		result = fmt.Sprint(accounts, err)
		if err == nil && slices.Contains(accounts, it.Account) {
			result = "found"
		}
	default:
		t.Fatalf("unknown call %q", call)
	}
	fmt.Printf("%s: %s\n", call, result)
}
