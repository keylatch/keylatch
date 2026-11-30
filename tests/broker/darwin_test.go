//go:build broker && darwin

package broker_test

import (
	"os/exec"
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

func platformsServiceRunning(t *testing.T, _ *brokertest.Broker, _ brokertest.Status) {
	if out, err := exec.Command("launchctl", "print", "system/dev.keylatch.broker").CombinedOutput(); err != nil {
		t.Fatalf("the LaunchDaemon is not loaded: %v\n%s", err, out)
	}
}
