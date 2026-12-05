package onboarding

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerd"
)

func done(ids ...StepID) Probe {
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

func statuses(f *Flow) map[StepID]Status {
	m := map[StepID]Status{}
	for _, s := range f.State() {
		m[s.ID] = s.Status
	}
	return m
}

func TestStepOrder(t *testing.T) {
	want := []StepID{"vault", "connect", "broker", "agents", "check", "try"}
	if !reflect.DeepEqual(Steps(), want) {
		t.Fatalf("steps = %v", Steps())
	}
	f, err := New(Env{Path: PathCLI, GOOS: "linux"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []StepID
	for _, s := range f.State() {
		got = append(got, s.ID)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("state order = %v", got)
	}
}

func TestNewRejectsUnknownPath(t *testing.T) {
	if _, err := New(Env{Path: PathCLI, GOOS: "solaris"}, nil); err == nil {
		t.Error("an unknown system was accepted")
	}
	if _, err := New(Env{Path: "tablet", GOOS: "linux"}, nil); err == nil {
		t.Fatal("expected an error")
	}
}

func TestFlowPerPath(t *testing.T) {
	all := []StepID{StepVault, StepConnect, StepBroker, StepAgents, StepCheck, StepTry}
	tests := []struct {
		name     string
		env      Env
		probe    Probe
		want     map[StepID]Status
		next     StepID
		complete bool
	}{
		{
			name: "cli, nothing done",
			env:  Env{Path: PathCLI, GOOS: "linux"},
			want: map[StepID]Status{StepVault: StatusPending, StepConnect: StatusPending, StepBroker: StatusPending, StepAgents: StatusPending, StepCheck: StatusPending, StepTry: StatusPending},
			next: StepVault,
		},
		{
			name:  "cli re-run, first two done",
			env:   Env{Path: PathCLI, GOOS: "darwin"},
			probe: done(StepVault, StepConnect),
			want:  map[StepID]Status{StepVault: StatusDone, StepConnect: StatusDone, StepBroker: StatusPending, StepAgents: StatusPending, StepCheck: StatusPending, StepTry: StatusPending},
			next:  StepBroker,
		},
		{
			name:     "cli, everything done",
			env:      Env{Path: PathCLI, GOOS: "windows"},
			probe:    done(all...),
			want:     map[StepID]Status{StepVault: StatusDone, StepConnect: StatusDone, StepBroker: StatusDone, StepAgents: StatusDone, StepCheck: StatusDone, StepTry: StatusDone},
			complete: true,
		},
		{
			name: "docker, broker does not apply",
			env:  Env{Path: PathDocker, GOOS: "linux"},
			want: map[StepID]Status{StepVault: StatusPending, StepConnect: StatusPending, StepBroker: StatusNotApplicable, StepAgents: StatusPending, StepCheck: StatusPending, StepTry: StatusPending},
			next: StepVault,
		},
		{
			name:  "docker, the broker is not applicable even if a probe says done",
			env:   Env{Path: PathDocker, GOOS: "linux"},
			probe: done(StepVault, StepConnect, StepBroker),
			want:  map[StepID]Status{StepVault: StatusDone, StepConnect: StatusDone, StepBroker: StatusNotApplicable, StepAgents: StatusPending, StepCheck: StatusPending, StepTry: StatusPending},
			next:  StepAgents,
		},
		{
			name:     "docker, complete without the broker",
			env:      Env{Path: PathDocker, GOOS: "linux"},
			probe:    done(StepVault, StepConnect, StepAgents, StepCheck, StepTry),
			want:     map[StepID]Status{StepVault: StatusDone, StepConnect: StatusDone, StepBroker: StatusNotApplicable, StepAgents: StatusDone, StepCheck: StatusDone, StepTry: StatusDone},
			complete: true,
		},
		{
			name:  "desktop, vault done",
			env:   Env{Path: PathDesktop, GOOS: "darwin"},
			probe: done(StepVault),
			want:  map[StepID]Status{StepVault: StatusDone, StepConnect: StatusPending, StepBroker: StatusPending, StepAgents: StatusPending, StepCheck: StatusPending, StepTry: StatusPending},
			next:  StepConnect,
		},
		{
			name: "a skipped step does not block the flow",
			env:  Env{Path: PathCLI, GOOS: "linux"},
			probe: ProbeFunc(func(id StepID) Observation {
				if id == StepTry {
					return Observation{Status: StatusPending}
				}
				return Observation{Status: StatusSkipped}
			}),
			want: map[StepID]Status{StepVault: StatusSkipped, StepConnect: StatusSkipped, StepBroker: StatusSkipped, StepAgents: StatusSkipped, StepCheck: StatusSkipped, StepTry: StatusPending},
			next: StepTry,
		},
		{
			name: "a status that is not an outcome leaves the step pending",
			env:  Env{Path: PathCLI, GOOS: "linux"},
			probe: ProbeFunc(func(StepID) Observation {
				return Observation{Status: StatusNotApplicable}
			}),
			want: map[StepID]Status{StepVault: StatusPending, StepConnect: StatusPending, StepBroker: StatusPending, StepAgents: StatusPending, StepCheck: StatusPending, StepTry: StatusPending},
			next: StepVault,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := New(tt.env, tt.probe)
			if err != nil {
				t.Fatal(err)
			}
			if got := statuses(f); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("statuses = %v\nwant       %v", got, tt.want)
			}
			next, more := f.Next()
			if more == tt.complete {
				t.Errorf("Next more = %v, Complete = %v", more, f.Complete())
			}
			if f.Complete() != tt.complete {
				t.Errorf("Complete = %v, want %v", f.Complete(), tt.complete)
			}
			if more && next.ID != tt.next {
				t.Errorf("Next = %s, want %s", next.ID, tt.next)
			}
		})
	}
}

func TestDockerBrokerNote(t *testing.T) {
	f, _ := New(Env{Path: PathDocker, GOOS: "linux"}, nil)
	for _, s := range f.State() {
		if s.ID == StepBroker && s.Note != "Not needed in Docker: the container is the boundary." {
			t.Errorf("note = %q", s.Note)
		}
	}
}

func TestStateIsDerivedFromTheProbeEachTime(t *testing.T) {
	vaultDone := false
	f, _ := New(Env{Path: PathCLI, GOOS: "linux"}, ProbeFunc(func(id StepID) Observation {
		if id == StepVault && vaultDone {
			return Observation{Status: StatusDone}
		}
		return Observation{}
	}))
	if s, _ := f.Next(); s.ID != StepVault {
		t.Fatalf("next = %s", s.ID)
	}
	vaultDone = true
	if s, _ := f.Next(); s.ID != StepConnect {
		t.Fatalf("after the probe changed, next = %s", s.ID)
	}
}

func TestRecordAndFailure(t *testing.T) {
	f, _ := New(Env{Path: PathCLI, GOOS: "linux"}, done(StepVault))
	f.Record(StepConnect, Observation{Status: StatusFailed, Err: ErrConnectVerifyFailed})
	next, more := f.Next()
	if !more || next.ID != StepConnect || next.Status != StatusFailed {
		t.Fatalf("next = %+v", next)
	}
	if !errors.Is(next.Err, ErrConnectVerifyFailed) {
		t.Fatalf("err = %v", next.Err)
	}
	f.Record(StepConnect, Observation{Status: StatusDone})
	if next, _ := f.Next(); next.ID != StepBroker {
		t.Fatalf("after recording done, next = %s", next.ID)
	}
	// A probe that reports the step done wins over a recorded skip or failure.
	f.Record(StepVault, Observation{Status: StatusSkipped})
	if got := statuses(f)[StepVault]; got != StatusDone {
		t.Fatalf("vault = %s", got)
	}
}

func TestRecordedFailureClearsWhenTheProbeSeesTheFix(t *testing.T) {
	fixed := false
	f, _ := New(Env{Path: PathDesktop, GOOS: "darwin"}, ProbeFunc(func(id StepID) Observation {
		if id == StepConnect && fixed {
			return Observation{Status: StatusDone}
		}
		return Observation{}
	}))
	f.Record(StepConnect, Observation{Status: StatusFailed, Err: errors.New("provider said: bad key 1234")})
	if got := statuses(f)[StepConnect]; got != StatusFailed {
		t.Fatalf("connect = %s", got)
	}
	fixed = true
	if got := statuses(f)[StepConnect]; got != StatusDone {
		t.Fatalf("after the fix, connect = %s", got)
	}
}

func TestStateJSONCarriesNoCause(t *testing.T) {
	f, _ := New(Env{Path: PathDesktop, GOOS: "windows"}, nil)
	f.Record(StepVault, Observation{Status: StatusFailed, Err: ErrVaultLocked.With(errors.New("vault output 5678"))})
	f.Record(StepConnect, Observation{Status: StatusFailed, Err: errors.New("provider body 9012")})
	b, err := json.Marshal(f.State())
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, leak := range []string{"5678", "9012"} {
		if strings.Contains(out, leak) {
			t.Errorf("state JSON leaks %q: %s", leak, out)
		}
	}
	for _, want := range []string{`"code":"vault_locked"`, `"code":"connect_verify_failed"`, `"next":"keylatch setup vault"`, `"status":"failed"`} {
		if !strings.Contains(out, want) {
			t.Errorf("state JSON lacks %s: %s", want, out)
		}
	}
	if b, _ := json.Marshal(ErrVaultLocked.With(errors.New("secret 3456"))); strings.Contains(string(b), "3456") {
		t.Errorf("error JSON leaks its cause: %s", b)
	}
}

func TestHintsOnlyOnTheCLIPath(t *testing.T) {
	for _, p := range []Path{PathDocker, PathDesktop} {
		f, _ := New(Env{Path: p, GOOS: "darwin"}, nil)
		if h := f.Hints(); len(h) != 0 {
			t.Errorf("%s: hints = %v", p, h)
		}
	}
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
		f, _ := New(Env{Path: PathCLI, GOOS: "linux", BrokerPlatform: platform}, done(StepVault))
		var broker StepState
		for _, s := range f.State() {
			if s.ID == StepBroker {
				broker = s
			}
		}
		if broker.Status != StatusSkipped {
			t.Fatalf("wsl=%v: status = %s", wsl, broker.Status)
		}
		if want := sentence(platform.Error()); broker.Note != want {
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
	f, _ := New(Env{Path: PathCLI, GOOS: "linux", BrokerPlatform: platform}, done(StepBroker))
	if got := statuses(f)[StepBroker]; got != StatusDone {
		t.Fatalf("broker = %s", got)
	}
}

func TestBrokerUnavailableDetailWithoutError(t *testing.T) {
	if BrokerUnavailableDetail(nil) != BrokerUnavailable {
		t.Error("nil should give the generic note")
	}
}

func TestExtras(t *testing.T) {
	tests := []struct {
		name string
		env  Env
		want int
	}{
		{"desktop on macOS, hidden by default", Env{Path: PathDesktop, GOOS: "darwin"}, 0},
		{"desktop on macOS, shown", Env{Path: PathDesktop, GOOS: "darwin", EndpointSecurity: true}, 1},
		{"desktop on Linux, flag set", Env{Path: PathDesktop, GOOS: "linux", EndpointSecurity: true}, 0},
		{"cli on macOS, flag set", Env{Path: PathCLI, GOOS: "darwin", EndpointSecurity: true}, 0},
		{"docker, flag set", Env{Path: PathDocker, GOOS: "darwin", EndpointSecurity: true}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := New(tt.env, nil)
			if got := len(f.Extras()); got != tt.want {
				t.Errorf("extras = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestHintsFollowThePublishedAssets(t *testing.T) {
	published := `[
	  {"platform":"darwin","artefact":"cli","published":true,"signed":true},
	  {"platform":"darwin","artefact":"desktop","published":true,"signed":true},
	  {"platform":"windows","artefact":"cli","published":true,"signed":false},
	  {"platform":"windows","artefact":"desktop","published":false,"signed":false},
	  {"platform":"linux","artefact":"cli","published":true,"signed":false},
	  {"platform":"linux","artefact":"desktop","published":true,"signed":false}]`
	assets, err := ParseAssets(published)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		env  Env
		want []string
	}{
		{"macOS signed, app published", Env{Path: PathCLI, GOOS: "darwin", Assets: assets}, []string{hintTexts.DesktopApp}},
		{"Windows unsigned, app not published", Env{Path: PathCLI, GOOS: "windows", Assets: assets}, []string{hintTexts.SmartScreen}},
		{"Linux, app published", Env{Path: PathCLI, GOOS: "linux", Assets: assets}, []string{hintTexts.DesktopApp}},
		{"development build on macOS", Env{Path: PathCLI, GOOS: "darwin"}, []string{hintTexts.Quarantine}},
		{"development build on Windows", Env{Path: PathCLI, GOOS: "windows"}, []string{hintTexts.SmartScreen}},
		{"development build on Linux", Env{Path: PathCLI, GOOS: "linux"}, nil},
		{"docker shows none", Env{Path: PathDocker, GOOS: "windows"}, nil},
		{"desktop shows none", Env{Path: PathDesktop, GOOS: "windows"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := New(tt.env, nil)
			if got := f.Hints(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("hints = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStateOfAsksTheProbeAboutOneStepOnly(t *testing.T) {
	var asked []StepID
	f, err := New(Env{Path: PathCLI, GOOS: "linux"}, ProbeFunc(func(id StepID) Observation {
		asked = append(asked, id)
		return Observation{Status: StatusDone}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := f.StateOf(StepConnect); got.ID != StepConnect || got.Status != StatusDone {
		t.Fatalf("StateOf = %+v", got)
	}
	if len(asked) != 1 || asked[0] != StepConnect {
		t.Fatalf("the probe was asked %v, want only connect", asked)
	}
}
