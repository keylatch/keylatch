package oskeystore

import (
	"errors"
	"strings"
	"testing"
)

func TestPlatformStoresRefuseUnderTestsUnlessOptedIn(t *testing.T) {
	testGuardOff = false
	t.Cleanup(func() { testGuardOff = true })
	t.Setenv("KEYLATCH_TEST_OS_KEYSTORE", "")

	for name, open := range map[string]func() (Store, error){"Default": Default, "PasswordPromptStore": PasswordPromptStore} {
		_, err := open()
		var u *UnavailableError
		if !errors.As(err, &u) || !strings.Contains(u.Reason, "tests must not reach the OS keychain") {
			t.Fatalf("%s: err = %#v", name, err)
		}
	}

	t.Setenv("KEYLATCH_TEST_OS_KEYSTORE", "1")
	if err := testGuard(); err != nil {
		t.Fatalf("opted-in live test refused: %v", err)
	}
}
