package doctor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSandboxHelperRow(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "sandbox.sock")
	if st := sandboxHelperRow(BrokerState{}, socket); !st.OK || st.Fix != "" {
		t.Fatalf("no broker: %+v", st)
	}
	st := sandboxHelperRow(BrokerState{Installed: true}, socket)
	if st.OK || st.Fix == "" {
		t.Fatalf("a broker without its helper must fail with a fix: %+v", st)
	}
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if st := sandboxHelperRow(BrokerState{Installed: true}, socket); !st.OK {
		t.Fatalf("a helper that is there: %+v", st)
	}
}
