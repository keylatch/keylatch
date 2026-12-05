package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/registry"
)

// setupConnections lists the connections that exist, by name. Tests replace it.
var setupConnections = func(c *cobra.Command) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cfg := loadCLIConfig(c)
	var out []string
	statuses, err := connections.Status(ctx, connections.StatusOptions{Namespace: "default"}, newDispatchedStore(cfg, llmcontext.DefaultLookup))
	if err == nil {
		for _, s := range statuses {
			out = append(out, s.Connection.Provider)
		}
	}
	if customs, err := customsecret.Load(paths.CustomSecrets(llmcontext.DefaultLookup)); err == nil {
		for _, s := range customs {
			out = append(out, s.Name)
		}
	}
	return out
}

// setupRunSelf runs this program with args, the way a person would type them.
// Provider connection stays in `connection add`; setup does not repeat it. Tests
// replace it.
var setupRunSelf = func(c *cobra.Command, stdin io.Reader, args ...string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(c.Context(), self, args...) //nolint:gosec // self is this executable, and args are built here
	if stdin == nil {
		stdin = os.Stdin
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, c.OutOrStdout(), c.ErrOrStderr()
	return cmd.Run()
}

// knownProvider reports whether id is a provider template or a catalog app.
func knownProvider(id string) bool {
	if t, err := registry.Get(id); err == nil && t.Custom == nil {
		return true
	}
	_, ok := catalogEntry(id)
	return ok
}

// mintedProvider reports whether runs of the provider hold only placeholders
// that Keylatch mints tokens for.
func mintedProvider(id string) bool {
	t, err := registry.Get(id)
	return err == nil && len(t.MintedFields) > 0 && t.RuntimeSupport.Preferred == "placeholder"
}

func (r *setupRun) stepConnect() error {
	text := r.flow.Text(onboarding.StepConnect)
	id, ref := r.o.connect, ""
	if id == "" {
		if !r.o.interactive {
			r.flow.Record(onboarding.StepConnect, onboarding.Observation{Status: onboarding.StatusSkipped})
			r.say("%s", text.Skipped)
			return nil
		}
		r.say("%s", text.Hint)
		ix, err := catalogIndex()
		if err != nil {
			return onboarding.ErrProviderUnknown.With(err)
		}
		if id, ref, err = pickProviderRef(r.out, ix, readLine); err != nil {
			if errors.Is(err, errPickCancelled) {
				r.flow.Record(onboarding.StepConnect, onboarding.Observation{Status: onboarding.StatusSkipped})
				r.say("%s", text.Skipped)
				return nil
			}
			return onboarding.ErrProviderUnknown.With(err)
		}
	}
	if !knownProvider(id) {
		return onboarding.ErrProviderUnknown.With(fmt.Errorf("%s", shown(id)))
	}
	args, stdin, err := r.connectArgs(id, ref)
	if err != nil {
		return err
	}
	if mintedProvider(id) {
		r.say("%s", onboarding.MintedHint)
	}
	if err := setupRunSelf(r.c, stdin, args...); err != nil {
		return onboarding.ErrConnectVerifyFailed.With(err)
	}
	r.connection = id
	r.flow.Record(onboarding.StepConnect, onboarding.Observation{Status: onboarding.StatusDone})
	r.say("%s", text.Done)
	return nil
}

// connectArgs builds the `connection add` command line. The secret never goes
// on it: a person types it at the hidden prompt, and a run that never prompts
// supplies it through the environment or one --stdin-field, which is written to
// the child's standard input.
func (r *setupRun) connectArgs(id, ref string) (args []string, stdin io.Reader, err error) {
	args = []string{"connection", "add", id}
	if r.o.interactive {
		return r.interactiveConnectArgs(id, ref)
	}
	args = append(args, "--non-interactive")
	switch {
	case ref != "":
		args = append(args, "--ref", ref)
	case r.o.fromEnv:
		if missing := missingKeyVars(id); len(missing) > 0 {
			return nil, nil, onboarding.ErrConnectKeyMissing.With(fmt.Errorf("set %s", strings.Join(missing, " and ")))
		}
		args = append(args, "--from-env")
	case len(r.o.stdinFields) == 1:
		fields, _ := ResolveStdinFields(r.o.stdinFields)
		for name, value := range fields {
			args = append(args, "-f", name+"=@-")
			if value == "@-" {
				stdin = r.c.InOrStdin()
				continue
			}
			r.say("%s", onboarding.StdinFieldWarning)
			stdin = strings.NewReader(value)
		}
	case len(r.o.stdinFields) > 1:
		return nil, nil, onboarding.ErrSetupFlag.With(errors.New("--connect takes one --stdin-field; give a provider with several secrets through the prompt"))
	default:
		return nil, nil, onboarding.ErrInputRequired
	}
	return args, stdin, nil
}

// interactiveConnectArgs offers a reference to an existing vault item for a
// provider with a single secret; every other secret is typed at the hidden
// prompt of `connection add`.
func (r *setupRun) interactiveConnectArgs(id, ref string) ([]string, io.Reader, error) {
	args := []string{"connection", "add", id}
	if ref != "" {
		return append(args, "--ref", ref), nil, nil
	}
	t, err := registry.Get(id)
	if err != nil || t.Custom != nil || len(t.SecretFields) != 1 {
		return args, nil, nil
	}
	ok, err := r.confirmNo("Use an existing vault item instead of typing the key?")
	if err != nil || !ok {
		return args, nil, err
	}
	for {
		line, err := r.ask("Reference (op://, aws-sm://, hashivault:// or bw://), Enter to type the key: ")
		if err != nil {
			return nil, nil, err
		}
		if line == "" {
			return args, nil, nil
		}
		if validReference(line) {
			return append(args, "--provider-ref", t.SecretFields[0].Name+"="+line), nil, nil
		}
		r.say("%s", onboarding.ReferenceFormat)
	}
}

// confirmNo asks a yes or no question whose default is No.
func (r *setupRun) confirmNo(prompt string) (bool, error) {
	line, err := r.ask(prompt + " (y/N): ")
	if err != nil {
		return false, err
	}
	switch strings.ToLower(line) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// shown quotes a value an error repeats back, unless it is long or holds
// white space: a pasted key or sentence is never echoed.
func shown(v string) string {
	if len(v) > 40 || strings.ContainsAny(v, " \t\r\n") {
		return "(not shown)"
	}
	return fmt.Sprintf("%q", v)
}

// validReference reports whether ref starts with a scheme a vault reads.
func validReference(ref string) bool {
	for _, scheme := range []string{"op://", "aws-sm://", "hashivault://", "bw://"} {
		if strings.HasPrefix(ref, scheme) && len(ref) > len(scheme) {
			return true
		}
	}
	return false
}

// missingKeyVars names the environment variables of the provider's secret
// fields that --from-env would read and that are not set.
func missingKeyVars(id string) []string {
	t, err := registry.Get(id)
	if err != nil {
		return nil
	}
	var out []string
	for _, f := range t.SecretFields {
		if f.EnvVar != "" && llmcontext.DefaultLookup(f.EnvVar) == "" {
			out = append(out, f.EnvVar)
		}
	}
	return out
}
