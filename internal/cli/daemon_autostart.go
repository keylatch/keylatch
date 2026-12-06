package cli

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/file"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/daemon"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// daemonStartWait is how long a started keylatchd has to answer on the control
// socket. A first start can show the keychain dialog only after it answers, so
// this does not include waiting on a person.
const daemonStartWait = 5 * time.Second

// daemonStarter is what StartInUserDaemon decides with; tests replace it.
var daemonStarter = daemonStart{
	goos:              runtime.GOOS,
	promptsPerProcess: vaultPromptsPerProcess,
	interactive:       stdinIsTTY,
	executable:        os.Executable,
	trusted:           trustedKeylatchd,
	environ:           os.Environ,
	start:             daemon.StartServe,
}

type daemonStart struct {
	goos string
	// promptsPerProcess reports that opening the vault asks for a password in every process.
	promptsPerProcess func(llmcontext.Lookup) bool
	interactive       func() bool
	executable        func() (string, error)
	// trusted returns the keylatchd to start for the running keylatch, or why none may be.
	trusted func(self string) (string, error)
	environ func() []string
	start   func(binary string, environ []string, ready func() bool, wait time.Duration) error
}

// StartInUserDaemon starts keylatchd for a command that would otherwise open
// the vault, and so ask for the keychain password, in its own process. The
// daemon opens the vault once and the commands it serves read through it. It is
// the function control.StartDaemon is set to.
//
// It starts nothing, and returns control.ErrStartDeclined, unless all of these
// hold: macOS; the vault asks for a password in each process that opens it; a
// person is at a terminal and nothing marks the caller as an agent or a
// service; keylatchd is next to keylatch. The caller has already ruled out an
// installed system broker and the --no-daemon-start flag.
func StartInUserDaemon(lookup llmcontext.Lookup, errOut io.Writer) error {
	return daemonStarter.run(lookup, errOut)
}

func (d daemonStart) run(lookup llmcontext.Lookup, errOut io.Writer) error {
	if d.goos != "darwin" || !d.promptsPerProcess(lookup) {
		return control.ErrStartDeclined
	}
	if callerkind.Local(lookup, d.interactive()).Kind != callerkind.Human {
		return control.ErrStartDeclined
	}
	self, err := d.executable()
	if err != nil {
		return control.ErrStartDeclined
	}
	binary, err := d.trusted(self)
	if err != nil {
		return control.ErrStartDeclined
	}
	fmt.Fprintln(errOut, "keylatch: starting keylatchd so the keychain password is asked once; the dialog names keylatchd")
	return d.start(binary, daemonEnvironment(d.environ()), func() bool {
		c, err := control.NewClient(lookup)
		return err == nil && c.Ping() == nil
	}, daemonStartWait)
}

// daemonEnvironment is the environment the started daemon gets: this
// process's, without what belongs to one caller's session. The daemon decides
// for each caller itself, and a variable that names a store descriptor, local
// mode or an agent session must not shape what it does for all of them.
func daemonEnvironment(environ []string) []string {
	drop := map[string]bool{control.LocalEnv: true, llmcontext.TicketEnv: true}
	for _, sig := range llmcontext.Signals {
		drop[sig.EnvKey] = true
	}
	var out []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if drop[name] || strings.HasPrefix(name, "KEYLATCH_BROKER_STORE_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// vaultPromptsPerProcess reports that the configured vault is the file vault
// and that opening it asks for the macOS keychain password in each process. It
// reads the configuration and the keyring header and never an identity, so it
// shows no dialog itself.
func vaultPromptsPerProcess(lookup llmcontext.Lookup) bool {
	name := ""
	if cfg, err := config.Load(paths.Config(lookup)); err == nil {
		name = cfg.Backend
	}
	if name == "" {
		name = lookup("KEYLATCH_BACKEND")
	}
	if canonical, ok := backend.CanonicalName(name); !ok || canonical != "file" {
		return false
	}
	return file.PromptsPerProcess(lookup)
}
