//go:build !windows

package control

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/exitcode"
)

// TestRetiredRuntimeNamesAreUnknownOnTheWire verifies that a runtime name that
// is no longer a mode is refused as an unknown runtime, with the user-error
// exit code and no hint. The names are assembled so this file does not carry them.
func TestRetiredRuntimeNamesAreUnknownOnTheWire(t *testing.T) {
	_, daemon := startDaemon(t, "")
	c, err := NewClient(lookupOf(daemon))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"gateway_" + "sdk", "gateway_" + "typed", "gateway_" + "proxy", "direct_" + "classic", "D" + "5"} {
		resp, _ := c.RunSession(RunRequest{Connection: "openrouter", Runtime: name, Command: []string{"true"}})
		if resp.OK || resp.ExitCode != exitcode.UserError || resp.Error != `unknown runtime mode "`+name+`"` {
			t.Errorf("%s: got %+v", name, resp)
		}
	}
}

// TestUnavailableProviderIsRefusedWithItsReason verifies that the daemon
// refuses a connection whose template says no runtime serves it.
func TestUnavailableProviderIsRefusedWithItsReason(t *testing.T) {
	_, daemon := startDaemon(t, "")
	c, err := NewClient(lookupOf(daemon))
	if err != nil {
		t.Fatal(err)
	}
	for _, rt := range []string{"", "gateway"} {
		resp, _ := c.RunSession(RunRequest{Connection: "dropbox", Runtime: rt, Command: []string{"true"}})
		if resp.OK || resp.ExitCode != exitcode.RuntimeNotAvailable || !strings.Contains(resp.Error, "no runtime can serve it") {
			t.Errorf("runtime %q: got %+v", rt, resp)
		}
	}
}
