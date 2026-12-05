package oskeystore

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestOSStatusError(t *testing.T) {
	if osStatusError("get", 0) != nil {
		t.Fatal("0 must be success")
	}
	if !errors.Is(osStatusError("get", -25300), ErrNotFound) {
		t.Fatal("-25300 must be not found")
	}
	for _, s := range []int{-25308, -128, -25293} {
		if err := osStatusError("get", s); !errors.Is(err, ErrDenied) {
			t.Fatalf("%d: %v", s, err)
		}
	}
	for _, s := range []int{-25294, -25291, -25307} {
		err := osStatusError("get", s)
		var u *UnavailableError
		if !errors.As(err, &u) || !errors.Is(err, ErrUnavailable) || !strings.Contains(u.Reason, "no default keychain in this session") {
			t.Fatalf("%d: %v", s, err)
		}
	}
	err := osStatusError("set", -50)
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrDenied) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("other status: %v", err)
	}
}

func TestKeychainLabel(t *testing.T) {
	if got := keychainLabel(ServiceVaultIdentity, "vault-1"); got != "Keylatch: vault identity vault-1" {
		t.Fatal(got)
	}
	if got := keychainLabel("x", "a"); got != "Keylatch: item a" {
		t.Fatal(got)
	}
}

func TestPackedAccounts(t *testing.T) {
	got := packedAccounts([]byte("a\x00b\nc\x00"))
	if !slices.Equal(got, []string{"a", "b\nc"}) {
		t.Fatalf("%q", got)
	}
	if len(packedAccounts(nil)) != 0 {
		t.Fatal("empty input must give no accounts")
	}
}

func TestKeychainLabelNamesEveryUse(t *testing.T) {
	for service, want := range map[string]string{
		ServiceSecret:            "Keylatch: secret a",
		ServiceFileKEK:           "Keylatch: file key a",
		ServiceGatewayCredential: "Keylatch: gateway credential a",
	} {
		if got := keychainLabel(service, "a"); got != want {
			t.Fatalf("%s: %q", service, got)
		}
	}
}

func TestCheckNames(t *testing.T) {
	for _, c := range [][2]string{{"", "a"}, {"s", ""}, {"s", "a\x00"}, {"s", "\xff"}} {
		if checkNames(c[0], c[1]) == nil {
			t.Fatalf("%q accepted", c)
		}
	}
	if err := checkNames("s", "ünï/a\nb"); err != nil {
		t.Fatal(err)
	}
}

func TestVaultIdentitySSHAdviceNamesTheMacAndTheExistingRotateFlag(t *testing.T) {
	want := "run this at the Mac, or there switch the vault to a passphrase with `keylatch config keys rotate --to passphrase`"
	if VaultIdentitySSHAdvice != want {
		t.Fatal(VaultIdentitySSHAdvice)
	}
}

func TestSharedKeychainMessagesKeepOnlyTheLoginSessionAdvice(t *testing.T) {
	denied := osStatusError("get", statusInteractionBlocked)
	if !errors.Is(denied, ErrDenied) || strings.Contains(denied.Error(), "passphrase") || !strings.Contains(denied.Error(), "macOS login session") {
		t.Fatal(denied)
	}
	if got := ApprovalAdvice("darwin"); strings.Contains(got, "passphrase") || strings.Count(got, "login session") != 1 {
		t.Fatal(got)
	}
}

func TestApprovalAdvice(t *testing.T) {
	if got := ApprovalAdvice("darwin"); !strings.Contains(got, "macOS login session") {
		t.Fatal(got)
	}
	for _, goos := range []string{"linux", "freebsd", "windows"} {
		got := ApprovalAdvice(goos)
		if strings.Contains(got, "macOS") || strings.Contains(got, "Mac") {
			t.Fatalf("%s: %q", goos, got)
		}
	}
	if got := ApprovalAdvice("linux"); !strings.Contains(got, "Secret Service") || !strings.Contains(got, "locked") {
		t.Fatal(got)
	}
	if got := ApprovalAdvice("windows"); !strings.Contains(got, "Credential Manager") {
		t.Fatal(got)
	}
}

func TestClassifyProtection(t *testing.T) {
	for _, c := range []struct {
		service                            string
		entries, prompting, anyApp, listed int
		want                               Protection
	}{
		{ServiceProtectedVaultIdentity, 0, 0, 0, 0, ProtectionUnknown},
		{ServiceProtectedVaultIdentity, 2, 2, 0, 0, ProtectionPasswordOnRead},
		{ServiceProtectedVaultIdentity, 2, 1, 0, 0, ProtectionWeakened},
		{ServiceProtectedVaultIdentity, 1, 1, 1, 0, ProtectionWeakened},
		{ServiceProtectedVaultIdentity, 1, 1, 0, 1, ProtectionWeakened},
		{ServiceProtectedVaultIdentity, 1, 0, 0, 1, ProtectionWeakened},
		{ServiceProtectedVaultIdentity, 1, 0, 0, 0, ProtectionWeakened},
		{ServiceVaultIdentity, 1, 0, 0, 1, ProtectionDefault},
		{ServiceVaultIdentity, 1, 0, 0, 0, ProtectionDefault},
		{ServiceVaultIdentity, 1, 0, 1, 0, ProtectionWeakened},
		{ServiceVaultIdentity, 1, 1, 0, 0, ProtectionPasswordOnRead},
	} {
		if got := classifyProtection(c.service, c.entries, c.prompting, c.anyApp, c.listed); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}

func TestDuplicateItemStatusIsErrExists(t *testing.T) {
	if err := osStatusError("write", statusDuplicateItem); !errors.Is(err, ErrExists) {
		t.Fatalf("err = %v", err)
	}
}

func TestPasswordPromptLabel(t *testing.T) {
	if got := keychainLabel(ServiceProtectedVaultIdentity, "vault-1"); got != "Keylatch: vault identity vault-1" {
		t.Fatalf("label = %q", got)
	}
}

func TestDocsGiveTheSameVaultIdentitySSHAdvice(t *testing.T) {
	for _, doc := range []string{"backends/keychain.md", "backends/file.md", "security/threat-model.md"} {
		b, err := os.ReadFile("../../docs/" + doc)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(string(b)), " ")
		for _, want := range []string{VaultIdentitySSHAdvice} {
			if !strings.Contains(text, want) {
				t.Errorf("%s lacks %q", doc, want)
			}
		}
	}
}
