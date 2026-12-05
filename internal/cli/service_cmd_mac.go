//go:build unix

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/exitcode"
)

// A macOS service is released its connection by who it is: the hidden account
// it runs as, and the program the LaunchDaemon starts for it. Enrolling it
// creates both, so there is no credential file to seal. The logic is kept
// apart from the registration in service_cmd_darwin.go so that it runs
// wherever the commands can be replaced.

// macServices is the manager of this Mac's service accounts; tests replace it.
var macServices = func() brokerd.MacServices {
	run := sudoRunner{inner: brokerd.ExecRunner{}, euid: os.Geteuid}
	svc := brokerd.MacServices{Run: run, Root: "/"}
	if macLock != nil {
		svc.Lock = macLock(run)
	}
	return svc
}

// macLock makes the lock that serialises account creation, and macCheckProgram
// refuses a program the broker would not enroll; macOS sets both, tests
// replace them.
var (
	macLock         func(brokerd.Runner) func(context.Context) (func(), error)
	macCheckProgram func(program []string) error
)

// macPinOf says what pins a program; tests replace it.
var macPinOf = func(ctx context.Context, program []string) (string, error) {
	return brokerd.MacPin(ctx, brokerd.ExecRunner{}, program)
}

// sudoRunner runs the commands that change the system as root, through sudo
// when this process is not root, and the ones that only read as the user.
type sudoRunner struct {
	inner brokerd.Runner
	euid  func() int
}

const sudoBin = "/usr/bin/sudo"

func (s sudoRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	if s.euid() == 0 || !needsRoot(name, args) {
		return s.inner.Run(ctx, stdin, name, args...)
	}
	return s.inner.Run(ctx, stdin, sudoBin, append([]string{name}, args...)...)
}

func needsRoot(name string, args []string) bool {
	if filepath.Base(name) != "dscl" {
		return true
	}
	for _, a := range args {
		if a == "-create" || a == "-delete" {
			return true
		}
	}
	return false
}

// macPrepare creates the account and LaunchDaemon of a service before the
// broker is asked to enroll it: the broker reads both. The service is loaded
// only once the broker has accepted, so it never runs before it is enrolled,
// and what was created is removed when the broker refuses.
func macPrepare(c *cobra.Command, _ string, units, program []string) (func(bool) error, error) {
	if len(units) != 1 {
		return nil, NewUsageError("service enroll: a macOS service is one --unit <name>.service, which has an account and a program of its own")
	}
	name, err := brokerd.MacServiceName(units[0])
	if err != nil {
		return nil, NewUsageError("service enroll: %v", err)
	}
	if len(program) == 0 || !filepath.IsAbs(program[0]) {
		return nil, NewUsageError("service enroll: name the program the service runs after --, by its absolute path: keylatch broker service add <connection> --unit %s -- /usr/local/bin/keylatch run <connection> --runtime service -- /path/to/program [args...]", units[0])
	}
	if macCheckProgram != nil {
		if err := macCheckProgram(program); err != nil {
			return nil, NewUsageError("service enroll: %v", err)
		}
	}
	ctx := c.Context()
	svc := macServices()
	replace := false
	if svc.Exists(ctx, name) {
		services, err := listServices(c)
		if err != nil {
			return nil, err
		}
		for _, s := range services {
			replace = replace || s.Unit == units[0]
		}
		if !replace {
			acct := brokerd.MacServiceAccount(name)
			label := brokerd.MacServiceLabel(name)
			return nil, NewUsageError("service enroll: the account %s or its LaunchDaemon exists and is not one of yours. Remove it first, or pick another name: sudo launchctl bootout system/%s; sudo rm /Library/LaunchDaemons/%s.plist; sudo dscl . -delete /Users/%s", acct, label, label, acct)
		}
	}
	pin, err := macPinOf(ctx, program)
	if err != nil {
		return nil, withExitCode(exitcode.OperationFailed, fmt.Errorf("service enroll: read the code requirement of %s: %w", program[0], err))
	}
	var previous []byte
	if replace {
		previous, _ = svc.ReadPlist(name)
	}
	if err := svc.Create(ctx, name, program, replace); err != nil {
		return nil, withExitCode(exitcode.OperationFailed, fmt.Errorf("service enroll: %w", err))
	}
	return func(enrolled bool) error {
		if !enrolled {
			if !replace {
				return svc.Remove(ctx, name)
			}
			if previous == nil {
				return nil
			}
			return errors.Join(svc.WritePlist(ctx, name, previous), svc.Load(ctx, name))
		}
		if err := svc.Load(ctx, name); err != nil {
			return fmt.Errorf("the service is enrolled but did not start (start it with sudo launchctl bootstrap system /Library/LaunchDaemons/%s.plist): %w", brokerd.MacServiceLabel(name), err)
		}
		out := c.OutOrStdout()
		fmt.Fprintf(out, "%s runs as %s: %s\n", units[0], brokerd.MacServiceAccount(name), strings.Join(program, " "))
		fmt.Fprintf(out, "pin: %s\n", pin)
		return nil
	}, nil
}

// macEnrolled reports an enrollment; the account and LaunchDaemon are loaded
// afterwards by the function macPrepare returned.
func macEnrolled(c *cobra.Command, connection string, units []string) error {
	out := c.OutOrStdout()
	fmt.Fprintf(out, "enrolled %s for %s\n", strings.Join(units, ", "), connection)
	fmt.Fprintf(out, "the service asks for the connection with:\n  keylatch run %s --runtime service -- <command>\n", connection)
	fmt.Fprintln(out, "the broker re-checks the account, the LaunchDaemon, the program and its pin on every release; 'keylatch broker service list' shows any change.")
	return nil
}

// macRevoke removes the account and LaunchDaemon of the services a revoke
// ends, once the broker has revoked them. A service that is still enrolled for
// another connection keeps them.
func macRevoke(c *cobra.Command, connection, unit string) (func() error, error) {
	enrolled, err := listServices(c)
	if err != nil {
		return nil, err
	}
	var units []string
	for _, s := range enrolled {
		if s.Connection == connection && (unit == "" || s.Unit == unit) {
			units = append(units, s.Unit)
		}
	}
	return func() error {
		out := c.OutOrStdout()
		remaining, err := listServices(c)
		if err != nil {
			return fmt.Errorf("revoked, but the services still enrolled could not be listed, so their accounts were left in place: %w", err)
		}
		still := map[string]bool{}
		for _, s := range remaining {
			still[s.Unit] = true
		}
		svc := macServices()
		var errs []error
		for _, u := range units {
			if still[u] {
				fmt.Fprintf(out, "revoked %s for %s; it is enrolled for another connection, so its account stays\n", u, connection)
				continue
			}
			name, err := brokerd.MacServiceName(u)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if err := svc.Remove(c.Context(), name); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", u, err))
				continue
			}
			fmt.Fprintf(out, "revoked %s for %s; removed its LaunchDaemon and the account %s\n", u, connection, brokerd.MacServiceAccount(name))
		}
		return errors.Join(errs...)
	}, nil
}
