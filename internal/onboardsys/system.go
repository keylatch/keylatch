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
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/policy/enforce"
)

// System is the machine the wizard acts on. The zero value is not usable: build
// one with New.
type System struct {
	installMu  sync.Mutex
	installing bool
	declinedAt time.Time
	tryMu      sync.Mutex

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
	run       func(ctx context.Context, name string, env []string, args ...string) ([]byte, error)
	elevate   func(ctx context.Context, exe, digest string) error
	trusted   func(path string) (resolved, digest string, ok bool)
	installed func() bool
	clock     func() time.Time
	decide    func(ctx context.Context, conn, mode string) enforce.Decision
	runCLI    func(ctx context.Context, exe string, args []string, out *limitWriter) error
}

// New returns a System for the running machine.
func New(env llmcontext.Lookup, cliPath func() (string, error), brokerPlatform func() error) *System {
	if env == nil {
		env = os.Getenv
	}
	s := &System{
		Env: env, CLIPath: cliPath, BrokerPlatform: brokerPlatform,
		lookPath: exec.LookPath,
		run: func(ctx context.Context, name string, env []string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // the absolute path lookPath found for op or bw
			cmd.Env = env
			return cmd.Output()
		},
		elevate: func(ctx context.Context, exe, digest string) error {
			return ElevateBrokerInstall(ctx, exe, Elevation{Digest: digest})
		},
		trusted: TrustedProgram,
		clock:   time.Now,
		decide:  defaultDecide,
		runCLI:  defaultRunCLI,
	}
	s.installed = func() bool { return brokerAnswers(s.lookup()) }
	return s
}

func (s *System) lookup() func(string) string {
	if s.Env != nil {
		return s.Env
	}
	return os.Getenv
}

// brokerAnswers reports whether the system broker is running here: its socket
// exists and a daemon owned by the broker's account (or root) answers on it, as
// the control client requires. KEYLATCH_SOCKET is ignored: it points commands at
// another daemon, and what the wizard shows is the machine's broker.
func brokerAnswers(lookup func(string) string) bool {
	own := func(key string) string {
		if key == "KEYLATCH_SOCKET" {
			return ""
		}
		return lookup(key)
	}
	if !control.BrokerInstalled(own) {
		return false
	}
	c, err := control.NewClient(own)
	return err == nil && c.Broker()
}
