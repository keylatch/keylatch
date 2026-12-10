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
Each container gets a pass of its own. ` + dockersetup.PassTerms + `
Once it has ended, requests from the container are refused until you run this
command again. A container that can control Docker is refused.`,
		Example: `  keylatch setup devcontainer`,
		Args:    cobra.NoArgs,
		RunE:    runSetupDevContainer,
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

func runSetupDevContainer(c *cobra.Command, _ []string) error {
	if err := refuseAgentSession(); err != nil {
		return err
	}
	if !setupDockerTerminal() {
		return withExitCode(exitcode.UserError, onboarding.ErrTerminalRequired)
	}
	return runSetupAttach(c, "")
}

// runSetupAttach connects a running container: the one named, or else the dev
// container of the folder the person is in. The agent session and the terminal
// were checked by the caller, before any docker call.
func runSetupAttach(c *cobra.Command, agent string) error {
	if c.Flags().Lookup("agent") != nil && c.Flags().Changed("agent") && agent == "" {
		return withExitCode(exitcode.UserError, onboarding.ErrContainerNone.With(nil))
	}
	sess, err := openDocker(c)
	if err != nil {
		return err
	}
	defer sess.release()
	st, ctx, out := sess.st, sess.ctx, sess.out
	folder, err := os.Getwd()
	if err != nil {
		return withExitCode(exitcode.UserError, onboarding.ErrDevContainerNone.With(err))
	}
	at := &dockersetup.Attach{Stack: st, Agent: agent, Folder: folder, Next: "keylatch setup devcontainer"}
	if agent != "" {
		at.Next = "keylatch setup docker --agent " + agent
	}
	screen := &terminalScreen{in: c.InOrStdin(), out: out}
	fmt.Fprintln(out)
	res := onboarding.Run(ctx, attachPlan(at, st, screen, out), screen)
	if res.State == onboarding.StateFinished {
		fmt.Fprint(out, "\nFinished. Open a new terminal in the container.\n"+
			"After you rebuild the container, run this command again.\n"+
			"This container has a pass of its own. "+dockersetup.PassTerms+"\n")
		return nil
	}
	if res.State == onboarding.StateSaved {
		fmt.Fprintln(out, "\nSaved, not tested yet.")
	} else {
		fmt.Fprintln(out)
	}
	return failedDocker(out, res.Failed)
}

// attachPlan is the checks that connect a container, and the request from
// inside it that proves them. The container is found, and refused if it
// controls Docker, before anything is asked or changed.
func attachPlan(at *dockersetup.Attach, st *dockersetup.Stack, screen onboarding.Screen, out io.Writer) onboarding.Plan {
	return onboarding.Plan{
		Path: onboarding.PathDevContainer,
		Checks: []onboarding.Check{
			programCheck(st),
			{ID: "docker", Test: st.Preflight},
			{ID: "target", Test: func(ctx context.Context) error { _, err := st.Target(ctx); return err },
				Fix: func(ctx context.Context, a onboarding.Asker) error { return confirmTarget(ctx, a, st) }},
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
					fmt.Fprintln(out, "\nLet this container use OpenRouter for up to 30 days while it uses it?\nIt ends after an hour unused; running this command again renews it.")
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
