// Package onboardsys does the machine-level work of the first-run flow for the
// desktop app: it finds out which vaults, agents and broker the machine has,
// and performs the choices a person makes in the wizard. The flow itself, and
// the text, live in internal/onboarding.
//
// Every failure is returned as an *onboarding.NextStepError, so a caller can
// show the next command without reading the underlying cause.
package onboardsys

import (
	"context"
	"os"
	"os/exec"

	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// System is the machine the wizard acts on. The zero value is not usable: build
// one with New.
type System struct {
	// Env looks up environment variables; nil selects the process environment.
	Env llmcontext.Lookup
	// CLIPath returns the keylatch command line program the broker install and
	// the agent hooks run. It is nil when the app ships without one.
	CLIPath func() (string, error)
	// BrokerPlatform is the broker's platform check (brokerd.CheckPlatform):
	// nil where the broker can run. A nil function counts as supported.
	BrokerPlatform func() error

	// The fields below are replaced in tests.
	lookPath  func(string) (string, error)
	run       func(ctx context.Context, name string, args ...string) ([]byte, error)
	elevate   func(ctx context.Context, exe string) error
	trusted   func(path string) (string, bool)
	installed func() bool
}

// New returns a System for the running machine.
func New(env llmcontext.Lookup, cliPath func() (string, error), brokerPlatform func() error) *System {
	if env == nil {
		env = os.Getenv
	}
	s := &System{
		Env: env, CLIPath: cliPath, BrokerPlatform: brokerPlatform,
		lookPath: exec.LookPath,
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).Output() //nolint:gosec // name is op or bw, found on PATH
		},
		elevate: func(ctx context.Context, exe string) error { return ElevateBrokerInstall(ctx, exe, Elevation{}) },
		trusted: TrustedExecutable,
	}
	s.installed = func() bool { return control.BrokerInstalled(s.lookup()) }
	return s
}

func (s *System) lookup() func(string) string {
	if s.Env != nil {
		return s.Env
	}
	return os.Getenv
}
