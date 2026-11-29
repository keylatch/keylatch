package doctor

import (
	"context"
	"runtime"
	"testing"

	kexec "github.com/keylatch/keylatch/internal/exec"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

func TestBrokerChecksIncludeSmartAppControlOnWindowsOnly(t *testing.T) {
	probe := func(context.Context, llmcontext.Lookup, kexec.CommandRunner) BrokerState { return BrokerState{} }
	found := false
	for _, c := range brokerChecks(llmcontext.DefaultLookup, nil, probe) {
		if c.fn(context.Background()).Name == "windows.smart_app_control" {
			found = true
		}
	}
	if want := runtime.GOOS == "windows"; found != want {
		t.Fatalf("Smart App Control row present = %v, want %v on %s", found, want, runtime.GOOS)
	}
}
