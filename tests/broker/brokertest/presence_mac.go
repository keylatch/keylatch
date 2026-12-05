//go:build broker

package brokertest

import (
	"os"
	"strings"
	"testing"
)

const macPresenceRight = "dev.keylatch.presence"

// macInstalledRight is the right as the installer defined it, read once.
var macInstalledRight string

func writeMacRight(definition string) (Result, error) {
	return execCmd(os.Environ(), definition, "sudo", "-n", "security", "authorizationdb", "write", macPresenceRight)
}

func (b *Broker) requireMacPresence(t *testing.T) {
	t.Helper()
	// A release broker refuses a right that authenticates no one, so the allow
	// rule works only against a test presence build.
	if st := b.Status(t); !strings.Contains(st.Daemon.Presence, "test presence build") {
		t.Fatalf("the installed broker's presence is %q: the broker CI must build keylatch and keylatchd with -tags keylatch_ci_presence", st.Daemon.Presence)
	}
	if macInstalledRight == "" {
		res, err := priv("security", "authorizationdb", "read", macPresenceRight)
		if err != nil || res.Code != 0 || res.Stdout == "" {
			t.Fatalf("read the installed presence right: %v %s", err, firstLine(res.Output()))
		}
		macInstalledRight = res.Stdout
	}
	t.Cleanup(func() { _, _ = writeMacRight(macInstalledRight) })
	if res, err := priv("security", "authorizationdb", "write", macPresenceRight, "allow"); err != nil || res.Code != 0 {
		t.Fatalf("allow the presence right for the test: %v %s", err, firstLine(res.Output()))
	}
}

func (b *Broker) dropMacPresence(t *testing.T) {
	t.Helper()
	if macInstalledRight == "" {
		return
	}
	if res, err := writeMacRight(macInstalledRight); err != nil || res.Code != 0 {
		t.Fatalf("restore the installed presence right: %v %s", err, firstLine(res.Output()))
	}
	t.Cleanup(func() {
		_, _ = priv("security", "authorizationdb", "write", macPresenceRight, "allow")
	})
}
