package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/dockersetup"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
)

func newSetupDevContainerCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "devcontainer",
		Short: "Let the dev container of this folder use Keylatch",
		Long: `Connect the running dev container of the folder you are in to the Keylatch
gateway in Docker (set up with 'keylatch setup docker'). It joins the
container to Keylatch's network, puts a pass in a file only the container's
user can read, adds one marked block to that user's shell profile, and sends
a test request from inside the container. It changes nothing in your project,
so teammates without Keylatch are not affected.

Start the dev container as usual first. After you rebuild it, run this again.
Each container gets a pass of its own. It lasts ` + dockersetup.PassLife + ` from when it was made; once it
has expired, requests from the container are refused until you run this command
again. A container that can control
Docker is refused.`,
		Example: `  keylatch setup devcontainer`,
		Args:    cobra.NoArgs,
		RunE:    func(c *cobra.Command, _ []string) error { return runSetupAttach(c, "") },
	}
}

// refuseAgentSession stops an agent session before any docker command: inside
// the container the check could not see the agent on this computer.
func refuseAgentSession() error {
	if llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
		return withExitCode(exitcode.SecurityBlock, onboarding.ErrAgentSession.With(errors.New(setupSecurityBlockMessage(llmcontext.DefaultLookup))))
	}
	return nil
}

// runSetupAttach connects a running container: the one named, or else the dev
// container of the folder the person is in.
func runSetupAttach(c *cobra.Command, agent string) error {
	if err := refuseAgentSession(); err != nil {
		return err
	}
	if !setupDockerTerminal() {
		return withExitCode(exitcode.UserError, onboarding.ErrTerminalRequired)
	}
	st, err := dockerStack()
	if err != nil {
		return withExitCode(exitcode.UserError, err)
	}
	folder, err := os.Getwd()
	if err != nil {
		return withExitCode(exitcode.UserError, onboarding.ErrDevContainerNone.With(err))
	}
	at := &dockersetup.Attach{Stack: st, Agent: agent, Folder: folder, Next: "keylatch setup devcontainer"}
	if agent != "" {
		at.Next = "keylatch setup docker --agent " + agent
	}
	ctx := c.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	out := c.OutOrStdout()
	screen := &terminalScreen{in: c.InOrStdin(), out: out}
	fmt.Fprintln(out)
	res := onboarding.Run(ctx, attachPlan(at, st, screen, out), screen)
	if res.State == onboarding.StateFinished {
		fmt.Fprint(out, "\nFinished. Open a new terminal in the container.\n"+
			"After you rebuild the container, run this command again.\n")
		if exp, err := at.PassExpires(ctx); err == nil {
			fmt.Fprintf(out, "This container has a pass of its own. It works until %s, %s after it was made.\n"+
				"After that, requests from the container are refused until you run this command again;\n"+
				"it asks you to type \"yes\" for a new pass.\n", exp.Local().Format("15:04"), dockersetup.PassLife)
		}
		return nil
	}
	if res.State == onboarding.StateSaved {
		fmt.Fprintln(out, "\nSaved, not tested yet.")
	} else {
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "  !!  %s\nNext: %s\n", res.Failed.Message, res.Failed.Next)
	return &CLIError{Class: "SetupFailed", Code: exitcode.OperationFailed, Message: res.Failed.Message, Quiet: true, Cause: res.Failed}
}

// attachPlan is the checks that connect a container, and the request from
// inside it that proves them. The container is found, and refused if it
// controls Docker, before anything is asked or changed.
func attachPlan(at *dockersetup.Attach, st *dockersetup.Stack, screen onboarding.Screen, out io.Writer) onboarding.Plan {
	return onboarding.Plan{
		Path: onboarding.PathDevContainer,
		Checks: []onboarding.Check{
			{ID: "docker", Test: st.Preflight},
			{ID: "container",
				Test: func(ctx context.Context) error {
					if err := at.Find(ctx); err != nil {
						return err
					}
					screen.Progress(onboarding.MarkOK, "Found "+at.Title())
					fmt.Fprintf(out, "      %s\n", at.Describe())
					return nil
				},
				Fix: func(ctx context.Context, a onboarding.Asker) error { return at.Choose(ctx, a) }},
			{ID: "folder", Test: at.FolderChecked, Fix: at.ConfirmFolder},
			{ID: "protection", Test: at.Protected, Fix: at.ConfirmWeak},
			{ID: "gateway", Test: at.Ready},
			{ID: "pass", Test: at.PassLive,
				Fix: func(ctx context.Context, _ onboarding.Asker) error {
					fmt.Fprintf(out, "\nLet this container use OpenRouter for %s?\n", dockersetup.PassLife)
					return at.PassCreate(ctx)
				}},
			{ID: "connected", OK: "Connected it to Keylatch", Test: at.Connected,
				Fix: func(ctx context.Context, _ onboarding.Asker) error { return at.Connect(ctx) }},
		},
		Prove: []onboarding.Check{
			{ID: "request", OK: "A test request from inside the container worked", Test: at.Try},
		},
	}
}
