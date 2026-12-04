package brokerd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// How the macOS uninstall runs: each step is a program by its absolute path, so
// the caller's PATH decides nothing for a command that runs as root, or Go code.
// No step runs a shell.

// MacStep is one step of removing the broker.
type MacStep struct {
	// Argv is the program, by absolute path, and its arguments. It is empty for a
	// step that is Go code.
	Argv []string
	// Do is the step when it is Go code.
	Do func(ctx context.Context, run Runner, out io.Writer) error
	// What says what a step that is Go code does.
	What string
	// Tolerant marks a step whose failure does not stop the uninstall: the job it
	// unloads may not be loaded, the right it removes may not be defined.
	Tolerant bool
}

// Describe is what the step is, as a person reads it: the command, quoted so that
// it can be pasted, or what the Go code does.
func (s MacStep) Describe() string {
	if len(s.Argv) == 0 {
		return s.What
	}
	quoted := make([]string, len(s.Argv))
	for i, a := range s.Argv {
		quoted[i] = shellQuote(a)
	}
	return strings.Join(quoted, " ")
}

var safeWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

func shellQuote(a string) string {
	if safeWord.MatchString(a) {
		return a
	}
	return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
}

// Run does the step.
func (s MacStep) Run(ctx context.Context, run Runner, out io.Writer) error {
	if s.Do != nil {
		return s.Do(ctx, run, out)
	}
	_, err := run.Run(ctx, nil, s.Argv[0], s.Argv[1:]...)
	return err
}

var macJobLabels = []string{MacBrokerLabel, MacAuthzLabel, MacSandboxLabel}

// MacUninstallSteps are the steps that remove the broker, in the order they are
// done: every job is unloaded and the wait for that to finish comes before any
// file or socket a job holds is removed, since a job still being unloaded keeps
// its sockets and one removed while it is gets made again. The broker's state
// stays.
func MacUninstallSteps() []MacStep {
	var steps []MacStep
	for _, label := range macJobLabels {
		steps = append(steps, MacStep{Argv: []string{macLaunchctl, "bootout", "system/" + label}, Tolerant: true})
	}
	steps = append(steps,
		MacStep{What: "wait for the broker's jobs to be unloaded", Do: func(ctx context.Context, run Runner, _ io.Writer) error { return WaitUnloaded(ctx, run) }},
		MacStep{Argv: []string{macSecurity, "authorizationdb", "remove", MacPresenceRight}, Tolerant: true},
		MacStep{Argv: []string{macRm, "-f", "/" + macDaemonPlist, "/" + macAuthzPlist, "/" + macSandboxPlist, macBrokerSocket, MacAuthzSocket, macSandboxSocket}},
		MacStep{What: "remove the services' jobs, property lists and accounts", Do: func(ctx context.Context, run Runner, out io.Writer) error {
			return RemoveMacServices(ctx, run, "/", out)
		}},
	)
	return steps
}

// Polling for jobs to be unloaded: how often, and for how long.
var (
	unloadPoll  = time.Second
	unloadLimit = 10 * time.Second
)

// WaitUnloaded waits, for a few seconds at most, until launchd reports none of the
// broker's jobs loaded, and fails when one still is: files are not removed from
// under a job that has not gone.
func WaitUnloaded(ctx context.Context, run Runner) error {
	return waitUnloaded(ctx, run, macJobLabels)
}

func waitUnloaded(ctx context.Context, run Runner, labels []string) error {
	deadline := time.Now().Add(unloadLimit)
	for {
		var loaded []string
		for _, l := range labels {
			if _, err := run.Run(ctx, nil, macLaunchctl, "print", "system/"+l); err == nil {
				loaded = append(loaded, l)
			}
		}
		if len(loaded) == 0 {
			return nil
		}
		if !time.Now().Add(unloadPoll).Before(deadline) {
			return fmt.Errorf("launchd still has %s loaded after %s", strings.Join(loaded, ", "), unloadLimit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(unloadPoll):
		}
	}
}

// macServiceAccountName is an account a service the broker's CLI created has:
// the prefix and a name the enrolment accepts.
var macServiceAccountName = regexp.MustCompile(`^` + macServiceAccountPrefix + `[a-z][a-z0-9_]{0,22}$`)

// RemoveMacServices removes every service the broker's CLI created: it unloads the
// job, waits for that, removes the property list under root, and deletes the
// account and its group. An account the CLI would not have made (a prefix match
// with another name) is left alone, and said so on out. Every failure is
// collected and returned.
func RemoveMacServices(ctx context.Context, run Runner, root string, out io.Writer) error {
	list, err := run.Run(ctx, nil, macDscl, ".", "-list", "/Users")
	if err != nil {
		return fmt.Errorf("list the accounts: %w", err)
	}
	var errs []error
	for _, line := range strings.Split(string(list), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || !strings.HasPrefix(f[0], macServiceAccountPrefix) {
			continue
		}
		// A listing is a name and a number: a name with a space in it is not one
		// a service was created with, whatever it starts with.
		account := f[0]
		if len(f) != 2 || !macServiceAccountName.MatchString(account) {
			fmt.Fprintf(out, "leaving %q alone: it is not the name of an account a service was created with\n", strings.TrimSpace(line))
			continue
		}
		errs = append(errs, removeMacService(ctx, run, root, strings.TrimPrefix(account, macServiceAccountPrefix)))
	}
	return errors.Join(errs...)
}

func removeMacService(ctx context.Context, run Runner, root, name string) error {
	label := MacServiceLabel(name)
	var errs []error
	if _, err := run.Run(ctx, nil, macLaunchctl, "print", "system/"+label); err == nil {
		if _, err := run.Run(ctx, nil, macLaunchctl, "bootout", "system/"+label); err != nil {
			errs = append(errs, fmt.Errorf("unload %s: %w", label, err))
		} else if err := waitUnloaded(ctx, run, []string{label}); err != nil {
			errs = append(errs, err)
		}
	}
	if err := os.Remove(macServicePlistPath(root, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove the property list of %s: %w", label, err))
	}
	account := MacServiceAccount(name)
	for _, record := range []string{"/Users/" + account, "/Groups/" + account} {
		if _, err := run.Run(ctx, nil, macDscl, ".", "-read", record); err != nil {
			continue // not there, or not readable: nothing to delete
		}
		if _, err := run.Run(ctx, nil, macDscl, ".", "-delete", record); err != nil {
			errs = append(errs, fmt.Errorf("delete %s: %w", record, err))
		}
	}
	return errors.Join(errs...)
}

// RestartMacSandboxHelper restarts the sandbox helper after an upgrade, but only
// if it is running: launchd starts it from the new program on the next
// connection, and restarting it ends the runs it holds.
func RestartMacSandboxHelper(ctx context.Context, run Runner, out io.Writer) error {
	state, err := run.Run(ctx, nil, macLaunchctl, "print", "system/"+MacSandboxLabel)
	if err != nil || !strings.Contains(string(state), "state = running") {
		fmt.Fprintln(out, "the sandbox helper is not running; its next start uses the new binary")
		return nil
	}
	fmt.Fprintln(out, "restarting the sandbox helper: contained runs under way end")
	_, err = run.Run(ctx, nil, macLaunchctl, "kickstart", "-k", "system/"+MacSandboxLabel)
	return err
}
