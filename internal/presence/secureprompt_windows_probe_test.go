//go:build windows

package presence

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// This probe settles the password check that needs nothing from Microsoft: a
// check by LogonUserW. It never runs unless asked:
//
//	KEYLATCH_PRESENCE_PROBE=1 go test ./internal/presence -run Password -v
//	    Creates a throwaway local account and checks the password check
//	    accepts the right password and refuses a wrong one. Needs an
//	    administrator shell; safe for a hosted CI runner.

const (
	logon32LogonNetwork    = 3
	logon32ProviderDefault = 0
)

var (
	advapi32      = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUser = advapi32.NewProc("LogonUserW")
)

// logonCheck reports whether the account accepts the password, without
// creating an interactive session: the check a service makes.
func logonCheck(user, domain, password string) error {
	// The prompt can answer as DOMAIN\user, as a UPN, or as a bare name with a
	// separate domain; LogonUserW takes the pieces.
	if domain == "" {
		if dom, name, ok := strings.Cut(user, `\`); ok {
			domain, user = dom, name
		} else if !strings.Contains(user, "@") {
			domain = "."
		}
	}
	u, err := windows.UTF16PtrFromString(user)
	if err != nil {
		return err
	}
	var d *uint16
	if domain != "" {
		if d, err = windows.UTF16PtrFromString(domain); err != nil {
			return err
		}
	}
	p, err := windows.UTF16PtrFromString(password)
	if err != nil {
		return err
	}
	var tok windows.Handle
	r, _, callErr := procLogonUser.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(p)),
		logon32LogonNetwork, logon32ProviderDefault, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		return callErr
	}
	return windows.CloseHandle(tok)
}

func TestPasswordCheckAcceptsOnlyTheRightPassword(t *testing.T) {
	if os.Getenv("KEYLATCH_PRESENCE_PROBE") == "" {
		t.Skip("Presence probe is off; set KEYLATCH_PRESENCE_PROBE=1 to check the password check with a throwaway account.")
	}
	const user = "klprobe"
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	password := "Kl-" + hex.EncodeToString(b) + "-Aa1"
	if out, err := exec.Command("net", "user", user, password, "/add").CombinedOutput(); err != nil {
		t.Skipf("The password check probe needs an administrator shell to create a throwaway account: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("net", "user", user, "/delete").Run() })

	if err := logonCheck(user, ".", password); err != nil {
		t.Fatalf("the right password was refused: %v", err)
	}
	if err := logonCheck(user, ".", password+"x"); err == nil {
		t.Fatal("a wrong password was accepted")
	}
}
