package onboardsys

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/keylatch/keylatch/internal/guard"
	"github.com/keylatch/keylatch/internal/harness"
	"github.com/keylatch/keylatch/internal/harness/installer"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/runner"
)

// Agent is one agent harness the wizard can protect.
type Agent struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Present is whether the agent is on this machine.
	Present bool `json:"present"`
	// Installed is whether keylatch's guard is already set up for it.
	Installed bool `json:"installed"`
}

// AgentResult is the outcome of setting up one agent: the change, as a diff, and
// whether it was written.
type AgentResult struct {
	ID      string   `json:"id"`
	Changed bool     `json:"changed"`
	Written bool     `json:"written"`
	Diffs   []string `json:"diffs,omitempty"`
}

func (s *System) harnessEnv() (harness.Env, error) { return harness.SystemEnv() }

// Agents lists the harnesses keylatch can set up, present ones first in the
// order the registry gives.
func (s *System) Agents() []Agent {
	env, err := s.harnessEnv()
	if err != nil {
		return nil
	}
	var out []Agent
	for _, d := range harness.Installable() {
		st := installer.Inspect(d, env)
		present := st.Detected || slices.ContainsFunc(d.Executables, func(exe string) bool {
			_, err := s.lookPath(exe)
			return err == nil
		})
		out = append(out, Agent{ID: d.ID, Name: d.Name, Present: present, Installed: st.Hook.Present})
	}
	return out
}

// AgentInstalled reports whether the guard is set up for at least one agent.
func (s *System) AgentInstalled() bool {
	for _, a := range s.Agents() {
		if a.Installed {
			return true
		}
	}
	return false
}

// InstallAgents sets up the guard and the state read denies for each agent. With
// dryRun it writes nothing and returns the diffs, so the person can review them
// first.
func (s *System) InstallAgents(ctx context.Context, ids []string, dryRun bool) ([]AgentResult, error) {
	if len(ids) == 0 {
		return nil, onboarding.ErrNoAgents
	}
	bin := ""
	if s.CLIPath != nil {
		p, err := s.CLIPath()
		if err != nil {
			return nil, onboarding.ErrAgentSetupFailed.With(err)
		}
		bin = p
	}
	var out []AgentResult
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return out, onboarding.ErrAgentSetupFailed.With(err)
		}
		d, ok := harness.Resolve(id)
		if !ok || d.Support != harness.SupportGuard {
			return out, onboarding.ErrNoAgents.With(fmt.Errorf("unknown agent %q", id))
		}
		res, err := guard.InstallHarness(d, installer.Options{}, guard.InstallOpts{KeylatchPath: bin, DryRun: dryRun})
		if err != nil {
			return out, onboarding.ErrAgentSetupFailed.With(err)
		}
		r := AgentResult{ID: id, Changed: res.Changed(), Written: !dryRun && res.Changed()}
		for _, c := range res.Changes {
			if c.Changed && c.Diff != "" {
				r.Diffs = append(r.Diffs, ReviewDiff(c.Diff))
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// The most of a change that is sent to the app for review.
const (
	maxDiffLines = 200
	maxDiffBytes = 16 << 10
)

// ReviewDiff reduces a unified diff to what a person reviews: the lines it adds
// and removes, with no context lines or file headers. Anything shaped like a
// credential is replaced, and the result is cut to a fixed size, so a change to
// a file that holds a secret cannot carry it to the app.
func ReviewDiff(diff string) string {
	var kept []string
	size := 0
	for _, line := range strings.Split(diff, "\n") {
		if len(line) == 0 || (line[0] != '+' && line[0] != '-') || strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") {
			continue
		}
		line = string(runner.Redact([]byte(line)))
		if len(kept) == maxDiffLines || size+len(line) > maxDiffBytes {
			kept = append(kept, "... the rest of the change is not shown")
			break
		}
		kept = append(kept, line)
		size += len(line) + 1
	}
	return strings.Join(kept, "\n")
}
