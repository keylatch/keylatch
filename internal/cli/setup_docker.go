package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/dockersetup"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/version"
)

// dockerRunner runs docker. Tests replace it.
var dockerRunner dockersetup.Runner = dockersetup.Exec{}

// setupDockerTerminal reports whether the person is at a terminal. Tests replace it.
var setupDockerTerminal = stdinIsTTY

var (
	dockerProjectRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	dockerImageRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
)

func newSetupDockerCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "docker",
		Short: "Run Keylatch in Docker and check that it works",
		Long: `Run the gateway in Docker. It asks where you keep your keys, takes your vault
login and your OpenRouter key at hidden prompts, starts the gateway, and sends
one real request through it. The vault login goes into a Docker volume that
only the gateway container can read; nothing secret goes in a command line or
a file on this computer. Run it again at any time: it skips what is done.

With --agent, connect a container that is already running instead: it joins
Keylatch's network, gets a pass in a file only its user can read and one marked
block in that user's shell profile, and sends a test request from inside. A
container that can control Docker is refused. Each container gets a pass of its
own, good for ` + dockersetup.PassLife + ` from when it was made; after that, requests from
the container are refused until you run the command again.`,
		Example: `  keylatch setup docker
  keylatch setup docker --agent my-agent`,
		Args: cobra.NoArgs,
		RunE: runSetupDocker,
	}
	cmd.Flags().String("agent", "", "connect this running container to Keylatch")
	return cmd
}

func dockerStack() (*dockersetup.Stack, error) {
	project := "keylatch-gateway"
	if v := os.Getenv("KEYLATCH_DOCKER_PROJECT"); v != "" {
		project = v
	}
	image := "ghcr.io/keylatch/keylatch:" + strings.TrimPrefix(version.Version, "v")
	if v := os.Getenv("KEYLATCH_DOCKER_IMAGE"); v != "" {
		image = v
	}
	probe := os.Getenv("KEYLATCH_DOCKER_PROBE_IMAGE")
	if !dockerProjectRE.MatchString(project) || !dockerImageRE.MatchString(image) || (probe != "" && !dockerImageRE.MatchString(probe)) {
		return nil, onboarding.ErrSetupFlag.With(errors.New("a KEYLATCH_DOCKER_ variable is not valid"))
	}
	cfg := paths.ConfigDir(llmcontext.DefaultLookup)
	return &dockersetup.Stack{
		Dir:       filepath.Join(cfg, "docker"),
		Protected: protectedFolders(cfg),
		Project:   project,
		Image:     image,
		Docker:    dockerRunner,

		ProbeImage: probe,
	}, nil
}

// protectedFolders are the folders on this computer that hold Keylatch's own
// state; a container that mounts one, or a folder above or below one, is refused.
func protectedFolders(config string) []string {
	out := append([]string{config}, paths.BrokerStateRoots()...)
	if home, err := os.UserHomeDir(); err == nil {
		for _, rel := range []string{".keylatch", ".config/keylatch", ".local/share/keylatch", ".local/state/keylatch", "Library/Application Support/keylatch"} {
			out = append(out, filepath.Join(home, rel))
		}
	}
	for _, env := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"} {
		if v := os.Getenv(env); v != "" {
			out = append(out, filepath.Join(v, "keylatch"))
		}
	}
	return out
}

func runSetupDocker(c *cobra.Command, _ []string) error {
	// An agent is refused before anything starts: inside the container the
	// check could not see the agent on this computer.
	if err := refuseAgentSession(); err != nil {
		return err
	}
	if c.Flags().Changed("agent") {
		agent, _ := c.Flags().GetString("agent")
		return runSetupAttach(c, agent)
	}
	if !setupDockerTerminal() {
		return withExitCode(exitcode.UserError, onboarding.ErrTerminalRequired)
	}
	st, err := dockerStack()
	if err != nil {
		return withExitCode(exitcode.UserError, err)
	}
	ctx := c.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	out := c.OutOrStdout()
	fmt.Fprintln(out, "\nKeylatch will run in Docker. Your AI agents can use your keys but never see them.")
	fmt.Fprintln(out)
	res := onboarding.Run(ctx, dockerPlan(st, out), &terminalScreen{in: c.InOrStdin(), out: out})
	if res.State == onboarding.StateFinished {
		fmt.Fprintf(out, "\nFinished. To connect an agent's container, run:\n"+
			"  keylatch setup docker --agent <container>\n"+
			"For a dev container, run this in the project folder:\n"+
			"  keylatch setup devcontainer\n"+
			"To connect something else by hand:\n"+
			"  address:  %s, from a container on the Docker network %s\n"+
			"  token:    the file %s in the Docker volume %s, good for "+dockersetup.PassLife+"\n"+
			"How an agent uses them is in docs/guides/docker.md.\n",
			st.Address(), st.Network(), st.PassFile(), st.PassVolume())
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

// dockerPlan is the checks that make Keylatch run in Docker, and the request
// that proves it.
func dockerPlan(st *dockersetup.Stack, out io.Writer) onboarding.Plan {
	return onboarding.Plan{
		Path: onboarding.PathDocker,
		Checks: []onboarding.Check{
			{ID: "docker", OK: "Docker is running", Test: st.Preflight},
			{ID: "image", OK: "Keylatch is downloaded", Test: st.Downloaded,
				Fix: func(ctx context.Context, _ onboarding.Asker) error { return st.Download(ctx) }},
			{ID: "login", Test: func(ctx context.Context) error { _, err := st.Vault(ctx); return err },
				Fix: func(ctx context.Context, a onboarding.Asker) error { return storeLogin(ctx, a, st) }},
			{ID: "connection", Test: st.Connected,
				Fix: func(ctx context.Context, a onboarding.Asker) error {
					fmt.Fprintln(out, "\n2 of 3  Which service should your agents use? openrouter")
					key, err := a.Secret(ctx, "Paste your OpenRouter key. It stays hidden")
					if err != nil {
						return err
					}
					if key == "" {
						return onboarding.ErrDockerKeyRejected
					}
					return st.Connect(ctx, []byte(key))
				}},
			{ID: "running", OK: "Keylatch is running", Test: st.Running,
				Fix: func(ctx context.Context, _ onboarding.Asker) error { return st.Start(ctx) }},
			{ID: "pass", Test: st.PassLive,
				Fix: func(ctx context.Context, _ onboarding.Asker) error {
					fmt.Fprintln(out, "\n3 of 3  Let agents in Docker use OpenRouter for 1 hour?")
					return st.CreatePass(ctx)
				}},
		},
		Prove: []onboarding.Check{
			{ID: "request", OK: "A test request to OpenRouter worked", Test: st.Try},
		},
	}
}

// storeLogin asks where the keys are kept and for the login to that vault.
func storeLogin(ctx context.Context, a onboarding.Asker, st *dockersetup.Stack) error {
	choice, err := a.Ask(ctx, "1 of 3  Where do you keep your keys?", []string{"1Password", "Bitwarden"})
	if err != nil {
		return err
	}
	var vault string
	type field struct{ file, prompt string }
	var fields []field
	switch choice {
	case "1Password":
		vault = dockersetup.OnePass
		fields = []field{{"op_service_account_token", "Paste your 1Password service account token. It stays hidden.\n(Get one at 1password.com: Developer, then Service Accounts.)\nToken"}}
	case "Bitwarden":
		vault = dockersetup.Bitwarden
		fields = []field{
			{"bw_clientid", "Paste your Bitwarden API key client_id. It stays hidden.\n(Get it at bitwarden.com: Settings, Security, Keys, then View API key.)\nclient_id"},
			{"bw_clientsecret", "client_secret"},
			{"bw_password", "Paste your Bitwarden master password. It stays hidden.\nPassword"},
		}
	default:
		return onboarding.ErrVaultUnknown
	}
	login := map[string][]byte{}
	for _, f := range fields {
		v, err := a.Secret(ctx, f.prompt)
		if err != nil {
			return err
		}
		if v == "" {
			return onboarding.ErrDockerVaultLogin
		}
		login[f.file] = []byte(v)
	}
	defer func() {
		for _, v := range login {
			clear(v)
		}
	}()
	return st.StoreLogin(ctx, vault, login)
}

// terminalScreen shows progress and asks questions on the person's terminal.
// A failure is not shown as it happens: the command prints it with the next step.
type terminalScreen struct {
	in  io.Reader
	out io.Writer
}

func (t *terminalScreen) Progress(m onboarding.Mark, line string) {
	if m == onboarding.MarkFailed {
		return
	}
	fmt.Fprintf(t.out, "  %-3s %s\n", m, line)
}

func (t *terminalScreen) Ask(ctx context.Context, prompt string, choices []string) (string, error) {
	fmt.Fprintln(t.out, prompt)
	for i, c := range choices {
		fmt.Fprintf(t.out, "  %d) %s\n", i+1, c)
	}
	for {
		if len(choices) > 0 {
			fmt.Fprint(t.out, "Choose [1]: ")
		}
		line, err := readTerminalLine(t.in)
		if err != nil {
			return "", onboarding.ErrCancelled
		}
		if len(choices) == 0 {
			return line, nil
		}
		if line == "" {
			return choices[0], nil
		}
		if n, err := strconv.Atoi(line); err == nil && n >= 1 && n <= len(choices) {
			return choices[n-1], nil
		}
	}
}

func (t *terminalScreen) Secret(ctx context.Context, prompt string) (string, error) {
	fmt.Fprintf(t.out, "%s: ", prompt)
	v, err := promptHiddenFn()
	fmt.Fprintln(t.out)
	if err != nil {
		return "", onboarding.ErrCancelled
	}
	return strings.TrimSpace(string(v)), nil
}

// readTerminalLine reads one line a byte at a time, so nothing after it is
// taken from the terminal's input before the next prompt reads it.
func readTerminalLine(r io.Reader) (string, error) {
	var line []byte
	b := make([]byte, 1)
	for {
		if _, err := r.Read(b); err != nil {
			return "", err
		}
		if b[0] == '\n' {
			return strings.TrimSpace(string(line)), nil
		}
		line = append(line, b[0])
	}
}
