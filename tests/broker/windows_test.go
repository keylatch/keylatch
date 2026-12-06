//go:build broker && windows

package broker_test

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

func platformsServiceRunning(t *testing.T, _ *brokertest.Broker, _ brokertest.Status) {
	out, err := exec.Command("sc.exe", "query", "keylatch").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "RUNNING") {
		t.Fatalf("the keylatch broker service is not running: %v\n%s", err, out)
	}
}
