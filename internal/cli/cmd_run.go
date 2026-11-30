package cli

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/keylatch/keylatch/internal/harness"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

// newRunTreeCmd returns `run`: a command with a connection's credentials, one
// provider action, or an agent harness in a registered session.
func newRunTreeCmd() *cobra.Command {
	conn, call := newRunCmd(), newCallCmd()
	cmd := &cobra.Command{
		Use:   "run [<connection>] [-- <command> [args...]]",
		Short: "Run a command, an action or an agent with Keylatch credentials",
		Long: `Run a command with a connection's credentials, call one provider action, or
start an agent harness in a registered session.

  run <connection> -- <command>   run the command; the connection's template picks the
                                  runtime mode and Keylatch mints credentials as needed
  run <connection> --action NAME  call one named action of the provider; no child process
  run --agent <harness> [-- args] start the harness from your own terminal, signed as an
                                  agent session so every process it starts is classified
                                  as an agent; needs no connection

--runtime overrides the mode the template picks; see 'keylatch help modes'.
'keylatch setup agent <harness>' offers a shell alias or a wrapper so typing the
harness name starts it through run --agent.`,
		Example: `  keylatch run openai -- python script.py
  keylatch run github --runtime gateway -- gh pr list
  keylatch run openai --action list-models --json
  keylatch run --agent claude-code -- --resume`,
		Args: cobra.ArbitraryArgs,
	}
	allFlagsFrom(cmd, conn)
	flagsFrom(cmd, call, "account", "include-headers", "machine-key", "namespace", "param", "remote")
	cmd.Flags().String("action", "", "call this provider action instead of starting a child process")
	cmd.Flags().String("agent", "", "start this agent harness (claude-code, codex, cursor, gemini-cli, opencode, aider, copilot-cli) in a registered session")
	cmd.RunE = func(c *cobra.Command, args []string) error {
		agentName, _ := c.Flags().GetString("agent")
		action, _ := c.Flags().GetString("action")
		dash := c.ArgsLenAtDash()
		switch {
		case agentName != "":
			if action != "" {
				return NewUsageError("--agent and --action cannot be combined")
			}
			if dash > 0 || (dash < 0 && len(args) > 0) {
				return NewUsageError("--agent takes no connection; pass the harness's own arguments after --")
			}
			if dash == 0 {
				return runAgent(c, agentName, args)
			}
			return runAgent(c, agentName, nil)
		case action != "":
			if len(args) != 1 {
				return NewUsageError("--action needs exactly one connection: keylatch run <connection> --action NAME")
			}
			if dash >= 0 {
				return NewUsageError("--action starts no child process; remove the command after --")
			}
			return delegate(c, call, []string{args[0], action})
		}
		if dash < 0 && len(args) == 1 {
			return NewUsageError("name a command after --: keylatch run %s -- <command>, or give --action or --agent", args[0])
		}
		return delegate(c, conn, args)
	}
	return cmd
}

// runAgent starts a harness from the user's terminal with a signed session
// ticket, so the harness and everything it starts is classified as an agent.
func runAgent(c *cobra.Command, name string, extra []string) error {
	env := llmcontext.DefaultLookup
	if cl := llmcontext.Classify(env); cl.Detected() {
		return NewSecurityBlock("run --agent: refusing to run inside an agent session (signals: %s)", strings.Join(cl.Signals, ", "))
	}
	if err := requireInteractiveTerminal("run --agent", "KL-4120"); err != nil {
		return err
	}
	d, ok := harness.Resolve(name)
	if !ok {
		d, ok = harness.ByExecutable(name)
	}
	if !ok {
		return NewUsageError("run --agent: unknown harness %q (one of %s)", name, strings.Join(allHarnessIDs(), ", "))
	}
	exe, err := resolveAgentExecutable(env, d)
	if err != nil {
		return err
	}
	argv := append([]string{exe}, extra...)
	if brokerInstalled(env) {
		return launchThroughBroker(c, env, argv)
	}
	raw, err := issueLaunchTicket(env, d.ID)
	if err != nil {
		return NewInternalError("run --agent: %v", err)
	}
	ctx, stop := signal.NotifyContext(c.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	child := exec.CommandContext(ctx, argv[0], argv[1:]...)
	child.Env = launchEnvironment(os.Environ(), raw)
	child.Stdin = c.InOrStdin()
	child.Stdout = c.OutOrStdout()
	child.Stderr = c.ErrOrStderr()
	return launchCommandError(superviseLaunch(child))
}

func allHarnessIDs() []string {
	var ids []string
	for _, d := range harness.All() {
		ids = append(ids, d.ID)
	}
	return ids
}

func noAgentExecutable(d harness.Descriptor) error {
	return fmt.Errorf("run --agent: %s is not installed or not on PATH (looked for %s); install it, or run 'keylatch setup agent %s' to record where it is",
		d.ID, strings.Join(d.Executables, ", "), d.ID)
}
