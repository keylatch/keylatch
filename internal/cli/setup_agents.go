package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/keylatch/keylatch/internal/harness"
	"github.com/keylatch/keylatch/internal/onboarding"
)

// setupAgentRows inspects every harness on this machine. Tests replace it.
var setupAgentRows = func() []agentRow {
	env, err := harness.SystemEnv()
	if err != nil {
		return nil
	}
	return collectAgents(env, exec.LookPath, func(p string) bool { _, err := os.Stat(p); return err == nil })
}

// installedAgents returns the harnesses that already have the guard installed.
func installedAgents() []string {
	var ids []string
	for _, row := range setupAgentRows() {
		if row.Support == string(harness.SupportGuard) && row.Hook == stateInstalled {
			ids = append(ids, row.ID)
		}
	}
	return ids
}

// detectedAgents returns the harnesses found on this machine that setup can
// install a guard into and has not yet.
func detectedAgents() []string {
	var ids []string
	for _, row := range setupAgentRows() {
		if row.Support == string(harness.SupportGuard) && row.Detected && row.Hook != stateInstalled {
			ids = append(ids, row.ID)
		}
	}
	return ids
}

func (r *setupRun) stepAgents() error {
	text := r.flow.Text(onboarding.StepAgents)
	ids := r.o.agents
	if len(ids) == 0 {
		found := detectedAgents()
		if len(found) == 0 {
			r.say("No agent was found on this machine, or each one already has the guard.")
			r.flow.Record(onboarding.StepAgents, onboarding.Observation{Status: onboarding.StatusSkipped})
			return nil
		}
		r.say("%s", text.Hint)
		var err error
		if ids, err = r.pickAgents(text, found); err != nil {
			return err
		}
	}
	targets, err := resolveAgents(ids)
	if err != nil {
		return err
	}
	set := 0
	for _, d := range targets {
		err := r.setupAgent(d)
		if errors.Is(err, errAgentChangeDeclined) {
			r.say("Skipped %s: no change was made.", d.Name)
			continue
		}
		if err != nil {
			return onboarding.ErrAgentSetupFailed.With(fmt.Errorf("%s: %w", d.ID, err))
		}
		set++
	}
	status := onboarding.StatusDone
	if set == 0 {
		status = onboarding.StatusSkipped
		r.say("%s", text.Skipped)
	} else {
		r.say("%s", text.Done)
	}
	r.flow.Record(onboarding.StepAgents, onboarding.Observation{Status: status})
	return nil
}

// resolveAgents turns the names given into harnesses; a name that is no
// harness is an error that points to `setup agent`.
func resolveAgents(ids []string) ([]harness.Descriptor, error) {
	var out []harness.Descriptor
	for _, id := range ids {
		d, ok := harness.Resolve(id)
		if !ok {
			return nil, onboarding.ErrNoAgents.With(fmt.Errorf("%q is not a harness keylatch knows (one of %s)", id, strings.Join(installableIDs(), ", ")))
		}
		out = append(out, d)
	}
	return out, nil
}

// pickAgents lists the harnesses found and asks which to set up. Enter takes
// all of them; "none" takes none. With --yes all of them are taken.
func (r *setupRun) pickAgents(text onboarding.StepCopy, found []string) ([]string, error) {
	if !r.o.interactive {
		return found, nil
	}
	r.say("%s", text.Prompt)
	for i, id := range found {
		r.say("  %d) %s", i+1, id)
	}
	for {
		line, err := r.ask("Choose numbers or names separated by commas, Enter for all, none to skip: ")
		if err != nil {
			return nil, err
		}
		switch strings.ToLower(line) {
		case "":
			return found, nil
		case "none", "n", "no":
			return nil, nil
		}
		var out []string
		valid := true
		for _, part := range strings.Split(line, ",") {
			part = strings.TrimSpace(part)
			if n, err := strconv.Atoi(part); err == nil && n >= 1 && n <= len(found) {
				out = append(out, found[n-1])
			} else if d, ok := harness.Resolve(part); ok {
				out = append(out, d.ID)
			} else {
				valid = false
			}
		}
		if valid {
			return out, nil
		}
		r.say("Please choose from the list.")
	}
}

// errAgentChangeDeclined is a person saying no to one agent's change; setup
// leaves that agent alone and goes on.
var errAgentChangeDeclined = errors.New("the change was declined")

// setupAgent installs the guard and the state read denies of one harness
// through the code of `setup agent`: first the diff, which a person confirms,
// then the change, then the offer of an alias or wrapper.
func (r *setupRun) setupAgent(d harness.Descriptor) error {
	r.say("")
	r.say("-- %s", d.Name)
	if d.Support != harness.SupportGuard {
		return delegate(r.c, newAgentInstallCmd(), []string{d.ID})
	}
	if r.o.interactive {
		preview := newAgentInstallCmd()
		if err := preview.Flags().Set("dry-run", "true"); err != nil {
			return err
		}
		if err := delegate(r.c, preview, []string{d.ID}); err != nil {
			return err
		}
		ok, err := r.confirm("Make this change?")
		if err != nil {
			return err
		}
		if !ok {
			return errAgentChangeDeclined
		}
	}
	if err := delegate(r.c, newAgentInstallCmd(), []string{d.ID}); err != nil {
		return err
	}
	if r.o.interactive {
		return offerAgentLauncher(r.c, d, false)
	}
	// Writing a shell alias or a wrapper on PATH changes what runs when you type
	// the harness name: a person decides that, so an unattended run prints the
	// command instead.
	r.say(onboarding.LauncherLater, d.Name, d.ID)
	return nil
}

// agentsDone reports whether the agents step has nothing left to do: every
// harness named with --agents has the guard, or, without --agents, any does.
func agentsDone(named, installed []string) bool {
	if len(named) == 0 {
		return len(installed) > 0
	}
	for _, n := range named {
		d, ok := harness.Resolve(n)
		if !ok || !slices.Contains(installed, d.ID) {
			return false
		}
	}
	return true
}
