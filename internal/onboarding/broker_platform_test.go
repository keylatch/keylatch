package onboarding_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerd"
	. "github.com/keylatch/keylatch/internal/onboarding"
)

// These tests use the broker's platform check, which imports the UI server, which
// imports this package: they live outside it.

func doneProbe(ids ...StepID) Probe {
	set := map[StepID]bool{}
	for _, id := range ids {
		set[id] = true
	}
	return ProbeFunc(func(id StepID) Observation {
		if set[id] {
			return Observation{Status: StatusDone}
		}
		return Observation{}
	})
}

func TestBrokerWithoutSystemd(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc/sys/fs/binfmt_misc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, wsl := range []bool{false, true} {
		if wsl {
			if err := os.WriteFile(filepath.Join(root, "proc/sys/fs/binfmt_misc/WSLInterop"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		platform := brokerd.LinuxPlatform(root)
		if !errors.Is(platform, brokerd.ErrNoSystemd) {
			t.Fatalf("platform = %v", platform)
		}
		f, _ := New(Env{Path: PathCLI, GOOS: "linux", BrokerPlatform: platform}, doneProbe(StepVault))
		var broker StepState
		for _, s := range f.State() {
			if s.ID == StepBroker {
				broker = s
			}
		}
		if broker.Status != StatusSkipped {
			t.Fatalf("wsl=%v: status = %s", wsl, broker.Status)
		}
		if want := strings.ToUpper(platform.Error()[:1]) + platform.Error()[1:]; broker.Note != want {
			t.Errorf("wsl=%v: note = %q, want %q", wsl, broker.Note, want)
		}
		if strings.Count(broker.Note, "in-user mode") > strings.Count(platform.Error(), "in-user mode") {
			t.Errorf("wsl=%v: the note repeats the in-user explanation", wsl)
		}
		if wsl && !strings.Contains(broker.Note, "wsl.conf") {
			t.Errorf("the WSL note lacks the wsl.conf steps")
		}
		// The flow still reaches the end without the broker.
		f.Record(StepConnect, Observation{Status: StatusDone})
		if next, _ := f.Next(); next.ID != StepAgents {
			t.Errorf("next = %s, want agents", next.ID)
		}
	}
}

func TestBrokerAlreadyInstalledStaysDone(t *testing.T) {
	platform := &brokerd.PlatformError{Reason: "systemd is not running here"}
	f, _ := New(Env{Path: PathCLI, GOOS: "linux", BrokerPlatform: platform}, doneProbe(StepBroker))
	if got := brokerStatus(f); got != StatusDone {
		t.Fatalf("broker = %s", got)
	}
}

func brokerStatus(f *Flow) Status {
	for _, s := range f.State() {
		if s.ID == StepBroker {
			return s.Status
		}
	}
	return ""
}
