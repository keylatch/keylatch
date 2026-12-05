package cli

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/doctor"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runtime"
)

// setupDoctor runs the checks. Tests replace it.
var setupDoctor = func(r *setupRun) (doctor.Report, error) {
	return doctor.Run(r.ctx(), doctor.Options{Env: llmcontext.DefaultLookup})
}

// stepCheck starts the gateway and runs doctor. It shows only what failed, each
// with the command that fixes it, and fails the step when anything did.
func (r *setupRun) stepCheck() error {
	text := r.flow.Text(onboarding.StepCheck)
	var gatewayErr error
	if !r.o.noDaemon {
		gatewayErr = setupStep3SpawnDaemon(r.c)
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
	if gatewayErr != nil {
		return onboarding.ErrGatewayNotRunning.With(gatewayErr)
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

// setupTryCaller is the kind the policy sees for the command setup prints: the
// one `run` classifies this process as. It is a host in a terminal-less shell
// and a service when the shell runs inside one, as a CI runner's does. Tests
// replace it.
var setupTryCaller = func() callerkind.Kind {
	return callerkind.Local(llmcontext.DefaultLookup, false).Kind
}

// setupHostDecision asks the policy whether the caller kind the test request
// runs as may use the connection under the runtime mode. Tests replace it.
var setupHostDecision = func(ctx context.Context, conn, mode string, kind callerkind.Kind) enforce.Decision {
	return enforce.Decide(ctx, enforce.Request{Connection: conn, Action: enforce.DefaultAction, Runtime: mode, Caller: kind})
}

// setupAllowHost runs `policy allow <conn> --as <kind> --runtime <mode>` with
// the terminal as it is, so the presence check and the audit entry are the ones
// that command always makes. Tests replace it.
var setupAllowHost = func(c *cobra.Command, conn, mode string, kind callerkind.Kind) error {
	cmd := newPolicyAllowCmd()
	if err := cmd.Flags().Set("as", string(kind)); err != nil {
		return err
	}
	if err := cmd.Flags().Set("runtime", mode); err != nil {
		return err
	}
	return delegate(c, cmd, []string{conn})
}

// hostRuntimeFor is the runtime mode a request of the connection from your own
// command asks the policy for, and so the mode to allow: the one `run` selects,
// which is the placeholder runtime only where the system broker serves it.
func hostRuntimeFor(conn string) string {
	t, err := registry.Get(conn)
	if err != nil {
		return connpolicy.RuntimeGateway
	}
	served := runtime.Served{}
	if brokerInstalled(llmcontext.DefaultLookup) {
		served = runtime.Served{Placeholder: true, Adapter: true}
	}
	return string(runtime.Select(t, served))
}

// tryConnection picks the connection the test request uses: the one this run
// added or was told with --connect; otherwise the only one there is, or the one
// a person picks. It returns "" when there is none to choose.
func (r *setupRun) tryConnection() (string, error) {
	if r.connection != "" {
		return r.connection, nil
	}
	if r.o.connect != "" {
		return r.o.connect, nil
	}
	seen := map[string]bool{}
	var names []string
	for _, n := range setupConnections(r.c) {
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	switch {
	case len(names) == 1:
		return names[0], nil
	case len(names) == 0:
		return "", nil
	case !r.o.interactive:
		r.say("%s", onboarding.TryWhichUnattended)
		return "", nil
	}
	r.say("%s", onboarding.TryWhich)
	for i, n := range names {
		r.say("  %d) %s", i+1, n)
	}
	line, err := r.ask("Choose a number or name, Enter to skip: ")
	if err != nil {
		return "", err
	}
	for i, n := range names {
		if line == n || line == strconv.Itoa(i+1) {
			return n, nil
		}
	}
	return "", nil
}

// stepTry prints the test command and, when a person agrees, runs it. A run
// with --yes only prints it: the request goes to the provider over the network,
// and an unattended setup does not send one on its own. When the default policy
// would refuse the command, it says so and names the command that allows it.
func (r *setupRun) stepTry() error {
	text := r.flow.Text(onboarding.StepTry)
	skip := func(say string) error {
		r.flow.Record(onboarding.StepTry, onboarding.Observation{Status: onboarding.StatusSkipped})
		r.say("%s", say)
		return nil
	}
	conn, err := r.tryConnection()
	if err != nil {
		return err
	}
	if conn == "" {
		return skip("No connection to try yet.")
	}
	argv, runnable := tryCommand(conn)
	line := "keylatch " + strings.Join(argv, " ")
	mode := hostRuntimeFor(conn)
	kind := setupTryCaller()
	decision := setupHostDecision(r.ctx(), conn, mode, kind)
	if !decision.Allow {
		r.result.Allow = "keylatch policy allow " + conn + " --as " + string(kind) + " --runtime " + mode
		r.say("%s", onboarding.TryDenied(string(kind)))
		r.say("")
		r.say("  %s", r.result.Allow)
		r.say("")
		if !r.o.interactive {
			r.say("%s", onboarding.TryAllowNeedsTerminal)
			r.say("")
		}
	}
	r.say("%s", text.Hint)
	r.say("")
	r.say("  %s", line)
	r.say("")
	r.result.Try = line
	if !runnable || !r.o.interactive {
		return skip(text.Skipped)
	}
	ok, err := r.confirm(text.Prompt)
	if err != nil {
		return err
	}
	if !ok {
		return skip(text.Skipped)
	}
	if !decision.Allow {
		if ok, err = r.confirmNo(onboarding.TryAllowQuestion(string(kind), conn)); err != nil {
			return err
		}
		if ok {
			if err := setupAllowHost(r.c, conn, mode, kind); err != nil {
				r.say("Not allowed: %v", err)
				ok = false
			}
		}
		if ok {
			decision = setupHostDecision(r.ctx(), conn, mode, kind)
			ok = decision.Allow
		}
		if !ok {
			return skip(onboarding.TryAllowDeclined)
		}
		r.result.Allow = ""
	}
	if decision.ApprovalRequired {
		return skip(onboarding.TryApprovalWaits)
	}
	if err := setupRunSelf(r.c, nil, argv...); err != nil {
		return onboarding.ErrTryFailed.With(err)
	}
	r.flow.Record(onboarding.StepTry, onboarding.Observation{Status: onboarding.StatusDone})
	r.say("%s", text.Done)
	return nil
}
