package cli

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/doctor"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/registry"
)

// setupDoctor runs the checks. Tests replace it.
var setupDoctor = func(r *setupRun) (doctor.Report, error) {
	return doctor.Run(r.ctx(), doctor.Options{Env: llmcontext.DefaultLookup})
}

// stepCheck starts the gateway and runs doctor. It shows only what failed, each
// with the command that fixes it, and fails the step when anything did.
func (r *setupRun) stepCheck() error {
	text := r.flow.Text(onboarding.StepCheck)
	if !r.o.noDaemon {
		setupStep3SpawnDaemon(r.c)
	}
	report, err := setupDoctor(r)
	if err != nil {
		return onboarding.ErrCheckFailed.With(err)
	}
	sum := &setupDoctorSummary{OK: report.OverallOK}
	for _, s := range report.Checks {
		switch {
		case s.Skipped:
		case !s.OK:
			sum.Fail++
			r.say("  [FAIL] %s: %s", s.Name, s.Detail)
			if s.Fix != "" {
				r.say("         fix: %s", s.Fix)
			}
		case s.Warn:
			sum.Warn++
		}
	}
	r.result.Doctor = sum
	if sum.Fail > 0 {
		return onboarding.ErrCheckFailed.With(fmt.Errorf("%d check(s) failed", sum.Fail))
	}
	r.flow.Record(onboarding.StepCheck, onboarding.Observation{Status: onboarding.StatusDone})
	r.say("%s", text.Done)
	return nil
}

// tryCommand returns the command that sends one request through keylatch for
// the connection, as arguments for `keylatch`, and whether keylatch can run it
// for you. A provider whose runs hold only placeholders has no generic request:
// the command is a template for the provider's own tool.
func tryCommand(conn string) (argv []string, runnable bool) {
	base := []string{"run", conn, "--"}
	if mintedProvider(conn) {
		return append(base, "<provider command>"), false
	}
	var endpoint string
	if t, err := registry.Get(conn); err == nil && t.Custom == nil {
		endpoint = t.TestStrategy.Endpoint
	} else if customs, err := customsecret.Load(paths.CustomSecrets(llmcontext.DefaultLookup)); err == nil {
		for _, s := range customs {
			if s.Name == conn && len(s.Hosts) > 0 && !strings.ContainsAny(s.Hosts[0], "*/") {
				endpoint = "https://" + s.Hosts[0] + "/"
			}
		}
	}
	if u, err := url.Parse(endpoint); err != nil || u.Scheme != "https" || u.Host == "" {
		return append(base, "<provider command>"), false
	}
	return append(base, "curl", "-sS", "--fail", "--max-time", "30", endpoint), true
}

// stepTry prints the test command and, when a person agrees, runs it. A run
// with --yes only prints it: the request goes to the provider over the network,
// and an unattended setup does not send one on its own.
func (r *setupRun) stepTry() error {
	text := r.flow.Text(onboarding.StepTry)
	conn := r.connection
	if conn == "" {
		conn = r.o.connect
	}
	if conn == "" {
		if names := setupConnections(r.c); len(names) > 0 {
			conn = names[0]
		}
	}
	if conn == "" {
		r.say("No connection yet, so there is nothing to try.")
		r.flow.Record(onboarding.StepTry, onboarding.Observation{Status: onboarding.StatusSkipped})
		return nil
	}
	argv, runnable := tryCommand(conn)
	line := "keylatch " + strings.Join(argv, " ")
	r.say("%s", text.Hint)
	r.say("")
	r.say("  %s", line)
	r.say("")
	r.result.Try = line
	if !runnable || !r.o.interactive {
		r.flow.Record(onboarding.StepTry, onboarding.Observation{Status: onboarding.StatusSkipped})
		r.say("%s", text.Skipped)
		return nil
	}
	ok, err := r.confirm(text.Prompt)
	if err != nil {
		return err
	}
	if !ok {
		r.flow.Record(onboarding.StepTry, onboarding.Observation{Status: onboarding.StatusSkipped})
		r.say("%s", text.Skipped)
		return nil
	}
	if err := setupRunSelf(r.c, nil, argv...); err != nil {
		return onboarding.ErrTryFailed.With(err)
	}
	r.flow.Record(onboarding.StepTry, onboarding.Observation{Status: onboarding.StatusDone})
	r.say("%s", text.Done)
	return nil
}
