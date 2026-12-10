// Package onboarding is the first-run flow shared by keylatch setup, the
// Docker guide and the desktop app: six steps, what each one says on each path,
// and the errors that name the next command. It does no I/O. Callers describe
// the machine in an Env and answer a Probe, and the flow works out what is done.
package onboarding

//go:generate go run ./cmd/gencopy -root ../..

import (
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Path is how keylatch is installed.
type Path string

// The three install paths.
const (
	PathCLI     Path = "cli"
	PathDocker  Path = "docker"
	PathDesktop Path = "desktop"
)

// PathGitHub names the plan of connecting GitHub. It is not an install path
// and is not in Paths.
const PathGitHub Path = "github"

// PathVM names the plan of giving a Linux VM access to GitHub. It is not an
// install path and is not in Paths.
const PathVM Path = "vm"

// PathSBX names the plan of giving a Docker Sandbox a GitHub pass. It is not
// an install path and is not in Paths.
const PathSBX Path = "sbx"

// PathDevContainer is a container that already runs, joined to the Docker
// gateway. It has no steps of its own, so it is not one of Paths.
const PathDevContainer Path = "devcontainer"

// Paths returns the install paths.
func Paths() []Path { return []Path{PathCLI, PathDocker, PathDesktop} }

// StepID names a step.
type StepID string

// The steps, in the order they run.
const (
	StepVault   StepID = "vault"
	StepConnect StepID = "connect"
	StepBroker  StepID = "broker"
	StepAgents  StepID = "agents"
	StepCheck   StepID = "check"
	StepTry     StepID = "try"
)

// Steps returns the steps in order.
func Steps() []StepID {
	return []StepID{StepVault, StepConnect, StepBroker, StepAgents, StepCheck, StepTry}
}

// Status is where a step stands.
type Status string

// The step statuses.
const (
	StatusPending       Status = "pending"
	StatusDone          Status = "done"
	StatusSkipped       Status = "skipped"
	StatusFailed        Status = "failed"
	StatusNotApplicable Status = "not-applicable"
)

// Statuses returns every status.
func Statuses() []Status {
	return []Status{StatusPending, StatusDone, StatusSkipped, StatusFailed, StatusNotApplicable}
}

// Observation is what a probe found out about one step. Only Done, Skipped and
// Failed count; anything else leaves the step pending.
type Observation struct {
	Status Status
	// Err says why a step failed. Use a *NextStepError so the person is told
	// what to run next.
	Err error
}

// Probe reports the state of a step from the machine: a vault is configured, a
// connection exists, the broker is installed. It is how a re-run finds the
// completed steps. Implementations do the I/O; the flow never does.
type Probe interface {
	Observe(StepID) Observation
}

// ProbeFunc is a Probe made from a function.
type ProbeFunc func(StepID) Observation

// Observe calls f.
func (f ProbeFunc) Observe(id StepID) Observation { return f(id) }

// Env describes the machine and the build. The flow reads nothing else.
type Env struct {
	Path Path
	// GOOS is the operating system: "linux", "darwin" or "windows".
	GOOS string
	// BrokerPlatform is the result of the broker's platform check
	// (brokerd.CheckPlatform): nil where the broker can run. A non-nil error
	// skips the broker step, and its text is shown as the explanation.
	BrokerPlatform error
	// EndpointSecurity shows the macOS Endpoint Security step of the desktop
	// path. It is off until the release includes the extension.
	EndpointSecurity bool
	// Assets is what the release publishes.
	Assets Assets
}

// StepState is one step as the CLI or the app shows it. It is safe to encode
// as JSON: the raw error stays out, and Error carries only the catalogue text.
type StepState struct {
	ID     StepID `json:"id"`
	Status Status `json:"status"`
	Title  string `json:"title"`
	// Note explains a skipped or not-applicable step.
	Note string `json:"note,omitempty"`
	// Error is the public form of Err for a failed step.
	Error *ErrorCopy `json:"error,omitempty"`
	// Err is set for a failed step. It can hold details from the vault or the
	// provider, so it is never encoded.
	Err error `json:"-"`
}

// Flow is the state machine of one run of onboarding. It is safe for
// concurrent use.
type Flow struct {
	env      Env
	probe    Probe
	mu       sync.Mutex
	recorded map[StepID]Observation
}

// New returns a flow for env. A nil probe leaves every step pending.
func New(env Env, probe Probe) (*Flow, error) {
	switch env.Path {
	case PathCLI, PathDocker, PathDesktop:
	default:
		return nil, fmt.Errorf("unknown onboarding path %q", env.Path)
	}
	switch env.GOOS {
	case "linux", "darwin", "windows":
	default:
		return nil, fmt.Errorf("unknown operating system %q", env.GOOS)
	}
	return &Flow{env: env, probe: probe, recorded: map[StepID]Observation{}}, nil
}

// Record stores the outcome of a step the caller just ran. A recorded outcome
// stands until the probe reports the step done: a step that failed, or that
// the person skipped, shows as done once the machine says it is.
func (f *Flow) Record(id StepID, o Observation) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recorded[id] = o
}

func (f *Flow) observe(id StepID) Observation {
	probed := Observation{Status: StatusPending}
	if f.probe != nil {
		if o := f.probe.Observe(id); counts(o.Status) {
			probed = o
		}
	}
	if probed.Status == StatusDone {
		return probed
	}
	f.mu.Lock()
	o, ok := f.recorded[id]
	f.mu.Unlock()
	if ok && counts(o.Status) {
		return o
	}
	return probed
}

func counts(s Status) bool {
	return s == StatusDone || s == StatusSkipped || s == StatusFailed
}

// State returns the six steps in order with their current status. It asks the
// probe each time it is called.
func (f *Flow) State() []StepState {
	out := make([]StepState, 0, len(Steps()))
	for _, id := range Steps() {
		out = append(out, f.state(id))
	}
	return out
}

// StateOf returns one step, asking the probe about that step only.
func (f *Flow) StateOf(id StepID) StepState { return f.state(id) }

func (f *Flow) state(id StepID) StepState {
	text := Text(f.env.Path, id)
	st := StepState{ID: id, Title: text.Title}
	if text.NotApplicable != "" {
		st.Status = StatusNotApplicable
		st.Note = text.NotApplicable
		return st
	}
	o := f.observe(id)
	st.Status = o.Status
	if o.Status == StatusFailed {
		st.Err = o.Err
		st.Error = publicError(id, o.Err)
	}
	if o.Status == StatusSkipped {
		st.Note = text.Skipped
	}
	if id == StepBroker && f.env.BrokerPlatform != nil && o.Status != StatusDone {
		st.Status, st.Err, st.Error = StatusSkipped, nil, nil
		st.Note = BrokerUnavailableDetail(f.env.BrokerPlatform)
	}
	return st
}

// publicError reduces err to catalogue text. An error that is not from the
// catalogue becomes the step's generic failure, so nothing from the vault or
// the provider leaks into a response.
func publicError(id StepID, err error) *ErrorCopy {
	var n *NextStepError
	if !errors.As(err, &n) {
		n = stepFailure(id)
	}
	c := n.Public()
	return &c
}

// sentence returns s with its first letter in upper case.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// Next returns the first step that is pending or failed. It reports false when
// there is nothing left to do.
func (f *Flow) Next() (StepState, bool) {
	for _, s := range f.State() {
		if s.Status == StatusPending || s.Status == StatusFailed {
			return s, true
		}
	}
	return StepState{}, false
}

// Complete reports whether every step is done, skipped or not applicable.
func (f *Flow) Complete() bool {
	_, more := f.Next()
	return !more
}

// Text returns the copy of a step on the flow's path.
func (f *Flow) Text(id StepID) StepCopy { return Text(f.env.Path, id) }

// Extras returns the extra items to show on the flow's path and system. The
// macOS Endpoint Security step is included only when Env.EndpointSecurity is set.
func (f *Flow) Extras() []Extra {
	var out []Extra
	for _, x := range Extras() {
		if x.Path != f.env.Path || x.GOOS != f.env.GOOS {
			continue
		}
		if x.ID == ExtraEndpointSecurity && !f.env.EndpointSecurity {
			continue
		}
		out = append(out, x)
	}
	return out
}

// Hints returns the release-dependent lines to show with the flow: the desktop
// app where it is published, and the signing workaround where the CLI is
// unsigned. Docker and the desktop app show none.
func (f *Flow) Hints() []string {
	if f.env.Path != PathCLI {
		return nil
	}
	var out []string
	if s := f.env.Assets.UnsignedHint(f.env.GOOS); s != "" {
		out = append(out, s)
	}
	if s := f.env.Assets.DesktopSuggestion(f.env.GOOS); s != "" {
		out = append(out, s)
	}
	return out
}
