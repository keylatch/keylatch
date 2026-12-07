package cli

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
)

func TestWindowsEnrollSealsNothing(t *testing.T) {
	f := newServiceFixture(t)
	f.broker.answer = func(brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{OK: true, Service: &brokerapi.ServiceResult{Capability: make([]byte, 32)}}
	}
	if err := f.run(t, "add", "app-db", "--unit", "a.service"); err != nil {
		t.Fatalf("service add: %v\n%s", err, f.out)
	}
	if len(f.sealed) != 0 {
		t.Fatalf("a Windows service holds no capability file, sealed %d times", len(f.sealed))
	}
	if !strings.Contains(f.out.String(), "keylatch run app-db --runtime service") {
		t.Fatalf("service add should say how to run the service:\n%s", f.out)
	}
}
