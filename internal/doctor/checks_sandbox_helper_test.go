package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxHelperRow(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "sandbox.sock")
	if st := sandboxHelperRow(BrokerState{}, socket, "check it"); !st.OK || st.Fix != "" {
		t.Fatalf("no broker: %+v", st)
	}
	st := sandboxHelperRow(BrokerState{Installed: true}, socket, "check it")
	if st.OK || !strings.HasSuffix(st.Fix, "check it") {
		t.Fatalf("a broker without its helper must fail with a fix: %+v", st)
	}
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if st := sandboxHelperRow(BrokerState{Installed: true}, socket, "check it"); !st.OK {
		t.Fatalf("a helper that is there: %+v", st)
	}
}

func TestSandboxHelperPlaceNamesTheServiceManager(t *testing.T) {
	socket, status := sandboxHelperPlace("linux")
	if socket != "/run/keylatch-sandbox/sandbox.sock" || !strings.HasPrefix(status, "systemctl ") {
		t.Fatalf("linux: %q %q", socket, status)
	}
	socket, status = sandboxHelperPlace("darwin")
	if socket != "/var/run/dev.keylatch.sandbox.sock" || !strings.HasPrefix(status, "launchctl print system/dev.keylatch.sandbox") {
		t.Fatalf("darwin: %q %q", socket, status)
	}
}
