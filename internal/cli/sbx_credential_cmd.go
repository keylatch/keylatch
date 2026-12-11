package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/sbxhelper"
)

// sbxGatewayListen is where the local gateway listens: the operator config's
// address, else the default. Neither the environment nor a flag can change
// it, so a caller cannot send the gateway token somewhere else. Replaced in
// tests.
var sbxGatewayListen = func() string {
	cfg, err := operatorConfig()
	if err != nil {
		return ""
	}
	bind, _ := gateway.ResolveBindAddr(defaultGatewayPort, settingsFromConfig(cfg).Listen, false, nil)
	return bind
}

// newSBXCredentialCmd is what the helper script of a Docker Sandbox runs. It
// prints one GitHub token for the one repository the sandbox was approved for
// and nothing else. It prints nothing and says why on stderr when it cannot,
// and it refuses an AI agent session.
func newSBXCredentialCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "sbx-credential <folder>",
		Short:  "Print a GitHub token for a Docker Sandbox's repository",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			code := runSBXCredential(c.Context(), llmcontext.DefaultLookup, args[0], c.OutOrStdout(), c.ErrOrStderr())
			if code != 0 {
				return reported(code, nil)
			}
			return nil
		},
	}
}

func runSBXCredential(ctx context.Context, env llmcontext.Lookup, dir string, out, errOut io.Writer) int {
	say := func(reason string) { fmt.Fprintf(errOut, "keylatch: %s\n", reason) }
	if llmcontext.IsLLMSession(env) {
		say("A GitHub pass is never given to an AI agent session.")
		return exitcode.SecurityBlock
	}
	name := filepath.Base(dir)
	if !filepath.IsAbs(dir) || !sbxhelper.ValidName(name) {
		say("The helper was not given a sandbox folder.")
		return exitcode.UserError
	}
	tok, err := sbxFetch(ctx, dir, name)
	if err != nil {
		var f *sbxhelper.Failure
		if errors.As(err, &f) {
			say(f.Reason)
		} else {
			say("A GitHub pass could not be made. Run: keylatch doctor")
		}
		return exitcode.OperationFailed
	}
	defer clear(tok)
	if _, err := out.Write(tok); err != nil {
		say("The token could not be written. Run: keylatch doctor")
		return exitcode.OperationFailed
	}
	return 0
}

// sbxFetch reads the sandbox's grant and asks the local gateway for a token.
func sbxFetch(ctx context.Context, dir, name string) ([]byte, error) {
	grant, err := sbxhelper.Read(dir, name)
	if err != nil {
		return nil, err
	}
	endpoint, err := sbxhelper.Endpoint(sbxGatewayListen())
	if err != nil {
		return nil, err
	}
	tok, err := sbxhelper.Fetch(ctx, nil, endpoint, name, grant)
	return []byte(tok), err
}
