//go:build broker && linux

package broker_test

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

func platformsServiceRunning(t *testing.T, _ *brokertest.Broker, st brokertest.Status) {
	out, _ := exec.Command("systemctl", "is-active", "keylatchd.socket").CombinedOutput()
	if got := strings.TrimSpace(string(out)); got != "active" {
		t.Fatalf("keylatchd.socket is %q, want active", got)
	}
	if brokertest.HasPolkit() && st.Daemon.Presence != "polkit" {
		t.Fatalf("presence = %q, want polkit", st.Daemon.Presence)
	}
}
