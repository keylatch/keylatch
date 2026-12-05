//go:build broker && (linux || darwin)

package broker_test

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// The sandbox helper takes who a run is for from a connection the broker passes
// it, and trusts it because it was accepted on the broker's socket, by that
// path. That holds against a compromised broker account only if the account
// cannot remove the socket and bind its own at the path: the directory the
// socket is in is not its to write.
func TestPlatformsBrokerSocketDirectoryIsClosedToTheBrokerAccount(t *testing.T) {
	b := brokertest.Setup(t)
	socket := brokertest.SocketPath()
	account := paths.BrokerUser
	as := func(script string, args ...string) brokertest.Result {
		return b.Privileged(t, "sudo", append([]string{"-n", "-u", account, "sh", "-c", script, "sh"}, args...)...)
	}
	// The control: the account writes where its own state is, so the refusals
	// below are the directory's and not an account that can write nowhere.
	state := "/var/lib/keylatch"
	if runtime.GOOS == "darwin" {
		state = "/var/db/keylatch"
	}
	if res := as(`touch "$1/.klprobe" && rm "$1/.klprobe"`, state); res.Code != 0 {
		t.Fatalf("the broker's account cannot write its own state directory %s, so its refusals below prove nothing:\n%s", state, res.Output())
	}
	dir := filepath.Dir(socket)
	for name, script := range map[string]string{
		"create a file":     `touch "$1/.klprobe"`,
		"remove the socket": `rm -f "$2"`,
		"move the socket":   `mv "$2" "$2.moved"`,
	} {
		if res := as(script, dir, socket); res.Code == 0 {
			t.Errorf("the broker's account could %s in %s", name, dir)
		}
	}
	if res := b.Privileged(t, "test", "-S", socket); res.Code != 0 {
		t.Fatalf("the broker's socket %s is gone after the account's attempts", socket)
	}
}
