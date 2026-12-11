package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/keylatch/keylatch/internal/dockersetup"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/version"
)

// dockerOS is the system the Docker rules are those of. Empty means this one;
// tests set it.
var dockerOS string

// dockerRunner runs docker. Nil means the docker program found on PATH; tests replace it.
var dockerRunner dockersetup.Runner

// setupDockerTerminal reports whether the person is at a terminal. Tests replace it.
var setupDockerTerminal = stdinIsTTY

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
Keylatch's network, gets a pass of its own in a file only its user can read and
one marked block in that user's shell profile, and sends a test request from
inside. A container that can control Docker is refused. ` + dockersetup.PassTerms,
		Example: `  keylatch setup docker
  keylatch setup docker --agent my-agent`,
		Args: cobra.NoArgs,
		RunE: runSetupDocker,
	}
	cmd.Flags().String("agent", "", "connect this running container to Keylatch")
	return cmd
}

func dockerStack(runner dockersetup.Runner) (*dockersetup.Stack, error) {
	st := &dockersetup.Stack{
		OS:           dockerOS,
		Dir:          filepath.Join(paths.ConfigDir(llmcontext.DefaultLookup), "docker"),
		Project:      "keylatch-gateway",
		Image:        dockersetup.ImageRef(version.Version, version.ImageDigest),
		Docker:       runner,
		DockerHost:   os.Getenv("DOCKER_HOST"),
		RuntimeDir:   os.Getenv("XDG_RUNTIME_DIR"),
		Protected:    protectedFolders(paths.ConfigDir(llmcontext.DefaultLookup)),
		ProgramFiles: programFolders(),
		HomeDir:      homeDir(),
	}
	return st, adjustDockerStack(st)
}

// protectedFolders are the folders on this computer that hold Keylatch's own
// state and the data of the container runtime, which holds its volumes; a
// container that mounts one, or a folder above or below one, is refused.
func protectedFolders(config string) []string {
	out := append([]string{config}, paths.BrokerStateRoots()...)
	if home := homeDir(); home != "" {
		for _, rel := range []string{".keylatch", ".config/keylatch", ".local/share/keylatch", ".local/state/keylatch", "Library/Application Support/keylatch"} {
			out = append(out, filepath.Join(home, rel))
		}
	}
	for _, env := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"} {
		if v := os.Getenv(env); v != "" {
			out = append(out, filepath.Join(v, "keylatch"))
		}
	}
	return append(out, dockersetup.RuntimeDataFolders(runtime.GOOS, homeDir(), hostEnv)...)
}

// programFolders are the folders of Windows where installed programs live.
func programFolders() []string {
	if runtime.GOOS != "windows" {
		return nil
	}
	var out []string
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if v := hostEnv(env); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// dockerSession is a Docker setup that holds the lock, so no other setup runs at once.
type dockerSession struct {
	st      *dockersetup.Stack
	ctx     context.Context
	out     io.Writer
	release func()
}

// openDocker finds the docker program, builds the stack and takes the lock.
func openDocker(c *cobra.Command) (*dockerSession, error) {
	out := c.OutOrStdout()
	runner := dockerRunner
	if runner == nil {
		exe, err := dockersetup.NewExec()
		if err != nil {
			return nil, failedDocker(out, err)
		}
		runner = exe
	}
	st, err := dockerStack(runner)
	if err != nil {
		return nil, withExitCode(exitcode.UserError, err)
	}
	ctx := c.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := confirmProgram(c, st, ctx); err != nil {
		return nil, failedDocker(out, err)
	}
	release, err := st.Begin(ctx)
	if err != nil {
		return nil, withExitCode(exitcode.OperationFailed, err)
	}
	return &dockerSession{st: st, ctx: ctx, out: out, release: release}, nil
}

func runSetupDocker(c *cobra.Command, _ []string) error {
	// An agent session is refused before anything starts: inside the
	// container the check cannot see the agent on this computer. This is a
	// check on this computer's environment and process ancestry, not a
	// barrier: an agent that can run Docker commands does not need this command.
	if err := refuseAgentSession(); err != nil {
		return err
	}
	if !setupDockerTerminal() {
		return withExitCode(exitcode.UserError, onboarding.ErrTerminalRequired)
	}
	if c.Flags().Changed("agent") {
		agent, _ := c.Flags().GetString("agent")
		return runSetupAttach(c, agent)
	}
	sess, err := openDocker(c)
	if err != nil {
		return err
	}
	defer sess.release()
	st, ctx, out := sess.st, sess.ctx, sess.out
	fmt.Fprintln(out, "\nKeylatch will run in Docker. Your AI agents can use your keys but never see them.")
	fmt.Fprintln(out)
	res := onboarding.Run(ctx, dockerPlan(st, out), &terminalScreen{in: c.InOrStdin(), out: out})
	if res.State == onboarding.StateFinished {
		fmt.Fprintf(out, "\nFinished. Keylatch is running and a test request to OpenRouter worked.\n\n"+
			"Your agents can now use OpenRouter through Keylatch without ever seeing your key.\n"+
			"To connect an agent's container, run:\n"+
			"  keylatch setup docker --agent <container>\n"+
			"For a dev container, run this in the project folder:\n"+
			"  keylatch setup devcontainer\n"+
			"To connect something else by hand:\n"+
			"  1. Put that container on the Docker network %q.\n"+
			"  2. Have it call %s instead of openrouter.ai.\n"+
			"  3. Give it the pass: the file %s in the Docker volume %q.\n"+
			"The pass keeps working while it is used, for up to 30 days. It ends after an hour unused;\n"+
			"run keylatch setup docker again to renew it.\n"+
			"To remove all of this later, run these two commands:\n  %s\n  %s\n",
			st.Network(), st.Address(), st.PassFile(), st.PassVolume(), st.RemoveCommands()[0], st.RemoveCommands()[1])
		return nil
	}
	if res.State == onboarding.StateSaved {
		fmt.Fprintln(out, "\nSaved, not tested yet.")
	} else {
		fmt.Fprintln(out)
	}
	return failedDocker(out, res.Failed)
}

// failedDocker says what is wrong in one sentence with the one thing to do.
func failedDocker(out io.Writer, err error) error {
	var n *onboarding.NextStepError
	if !errors.As(err, &n) {
		n = onboarding.ErrCheckFailed
	}
	fmt.Fprintf(out, "  !!  %s\nNext: %s\n", n.Message, n.Next)
	code := exitcode.OperationFailed
	if errors.Is(n, onboarding.ErrCancelled) {
		code = exitcode.UserError
	}
	return &CLIError{Class: "SetupFailed", Code: code, Message: n.Message, Quiet: true, Cause: n}
}

// dockerPlan is the checks that make Keylatch run in Docker, and the request
// that proves it.
func dockerPlan(st *dockersetup.Stack, out io.Writer) onboarding.Plan {
	return onboarding.Plan{
		Path: onboarding.PathDocker,
		Checks: []onboarding.Check{
			{ID: "docker", OK: "Docker is running", Test: st.Preflight},
			{ID: "target", Test: func(ctx context.Context) error { return showTarget(ctx, st, out) },
				Fix: func(ctx context.Context, a onboarding.Asker) error { return confirmTarget(ctx, a, st) }},
			{ID: "image", OK: "Keylatch is downloaded", Working: "Downloading Keylatch", Test: st.Downloaded,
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
			{ID: "running", OK: "Keylatch is running", Working: "Starting Keylatch", Test: st.Running,
				Fix: func(ctx context.Context, _ onboarding.Asker) error { return st.Start(ctx) }},
			{ID: "pass", Test: st.PassLive,
				Fix: func(ctx context.Context, _ onboarding.Asker) error {
					fmt.Fprintln(out, "\n3 of 3  Let agents in Docker use OpenRouter for up to 30 days while they use it?\nIt ends after an hour unused; running this command again renews it.")
					return st.CreatePass(ctx)
				}},
		},
		Prove: []onboarding.Check{
			{ID: "request", OK: "A test request to OpenRouter worked", Test: st.Try},
		},
	}
}

// confirmProgram asks the person to confirm a docker.exe that is outside
// Program Files. It runs before anything else is run, the lock included, since
// the lock already runs docker.
func confirmProgram(c *cobra.Command, st *dockersetup.Stack, ctx context.Context) error {
	if st.Program() == nil {
		return nil
	}
	screen := &terminalScreen{in: c.InOrStdin(), out: c.OutOrStdout()}
	ans, err := screen.Ask(ctx, "Keylatch will run the Docker program at "+st.ProgramPath()+", which is not in Program Files. Type \"yes\" if that is yours", nil)
	if err != nil {
		return err
	}
	if ans != "yes" {
		return st.Program()
	}
	return st.ConfirmProgram()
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
		fmt.Fprintf(t.out, "Type a number from 1 to %d, or press Enter for 1.\n", len(choices))
	}
}

func (t *terminalScreen) Secret(ctx context.Context, prompt string) (string, error) {
	fmt.Fprintf(t.out, "%s: ", prompt)
	restore := restoreTerminalOnInterrupt()
	v, err := promptHiddenFn()
	restore()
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

// showTarget says which image will get the vault login and which Docker will
// run it, before anything secret is asked for. It refuses a Docker on another
// computer and a recipe folder it cannot trust.
func showTarget(ctx context.Context, st *dockersetup.Stack, out io.Writer) error {
	host, err := st.Target(ctx)
	if err != nil {
		return err
	}
	if err := st.CheckFolder(); err != nil {
		return err
	}
	pin := "a tag, which is not pinned and can change"
	if st.Pinned() {
		pin = "pinned by its digest"
	}
	fmt.Fprintf(out, "  Image: %s (%s)\n", st.Image, pin)
	if p, ok := st.Docker.(interface{ Path() string }); ok {
		fmt.Fprintf(out, "  Docker program: %s\n", p.Path())
	}
	if os.Getenv("DOCKER_CONTEXT") != "" && os.Getenv("DOCKER_CONFIG") != "" {
		fmt.Fprintf(out, "  Docker settings: %s\n", os.Getenv("DOCKER_CONFIG"))
	}
	if host != "" {
		fmt.Fprintf(out, "  Docker at: %s\n", host)
	}
	if v := os.Getenv("KEYLATCH_CONFIG_DIR"); v != "" {
		fmt.Fprintf(out, "  Recipe folder: %s\n", st.Dir)
	}
	return nil
}

// confirmTarget asks the person to confirm a Docker socket Keylatch does not
// know, before any secret is asked for.
func confirmTarget(ctx context.Context, a onboarding.Asker, st *dockersetup.Stack) error {
	host, err := st.Target(ctx)
	if !errors.Is(err, onboarding.ErrDockerSocket) {
		return err
	}
	ans, err := a.Ask(ctx, "Keylatch will send your vault login to the Docker at "+host+". Type \"yes\" if that is yours", nil)
	if err != nil {
		return err
	}
	if ans != "yes" {
		return onboarding.ErrDockerSocket
	}
	return st.Confirm(host)
}

// restoreTerminalOnInterrupt makes Ctrl-C at a hidden prompt leave the terminal
// echoing again, and stop with the code of a run the person ended. The function
// it returns takes the guard away.
func restoreTerminalOnInterrupt() func() {
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return func() {}
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	done := make(chan struct{})
	go func() {
		select {
		case <-ch:
			_ = term.Restore(fd, state)
			fmt.Fprintln(os.Stderr, "\nStopped. Nothing was kept from this prompt. Run keylatch setup docker to start again.")
			os.Exit(exitcode.UserError)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

func homeDir() string {
	if runtime.GOOS == "windows" {
		if h := systemFolder("USERPROFILE"); h != "" {
			return h
		}
	}
	h, _ := os.UserHomeDir()
	return h
}

// hostEnv reads a setting of this computer. On Windows the folders come from
// the system, never from an environment variable that a program of the same
// user could have changed.
func hostEnv(key string) string {
	if runtime.GOOS == "windows" {
		return systemFolder(key)
	}
	return os.Getenv(key)
}
