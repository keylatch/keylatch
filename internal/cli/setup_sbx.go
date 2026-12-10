package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/githubapp"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/mintsession"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/sbxhelper"
)

const (
	// sbxReachLine stands for the success line, which names the repository.
	sbxReachLine = "\x00reach"
	// sbxRefresh is how often Docker Sandboxes asks the helper for a new
	// GitHub token. A GitHub token lives one hour.
	sbxRefresh = "55m"
	// sbxPassWindow is how long a sandbox's gateway token may keep renewing
	// while it is used. Each GitHub token it gets still lives one hour, and
	// the gateway token ends after an hour without use.
	sbxPassWindow = 30 * 24 * time.Hour
	sbxActor      = "sbx-"

	sbxQuick = 30 * time.Second
	sbxSlow  = 3 * time.Minute
)

// sbxBinary is the Docker Sandboxes command. Replaced in tests.
var sbxBinary = "sbx"

// sbxExecutable is the keylatch program the helper script runs. Replaced in
// tests.
var sbxExecutable = func() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

func newSetupSBXCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "sbx <sandbox>",
		Short: "Give a Docker Sandbox a GitHub pass for one repository",
		Long: `Give a Docker Sandbox (sbx) access to one GitHub repository without the agent in
the sandbox ever seeing a token. You choose the repository and approve once.
Keylatch then registers a helper with Docker Sandboxes. Every time the sandbox
needs GitHub, Docker Sandboxes runs the helper on this computer, the helper
asks the Keylatch gateway for a one-hour token for that repository only, and
Docker Sandboxes puts it into the sandbox's GitHub requests itself.

What this does not give you: Keylatch cannot check or record each request the
sandbox makes with the token, because Docker Sandboxes sends them. A program
that runs as you on this computer may be able to run the helper and get a
token for the same repository. The helper refuses an AI agent session, but
that is not a boundary against a program that hides what it is.

The sandbox keeps a pass for an hour without use. If it was unused longer, the
helper prints nothing and says to run this command again. GitHub must be
connected first; this command starts that when it is not. The gateway must be
running with its GitHub mint connection set, and its mint_policy must accept
the pass: either you approve with polkit, Touch ID or Windows Hello, or the
policy lists "human" in its callers. This is checked before you are asked.
With the pass the sandbox can read and change code and pull requests in that
repository. Run it yourself in a terminal.`,
		Example: `  keylatch setup sbx my-sandbox`,
		Args:    cobra.ExactArgs(1),
		RunE:    runSetupSBX,
	}
}

func runSetupSBX(c *cobra.Command, args []string) error {
	if llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
		RecordPresenceRefusal(c.Context(), presence.ActionGatewayToken)
		return withExitCode(exitcode.SecurityBlock, onboarding.ErrAgentSession.With(errors.New(setupSecurityBlockMessage(llmcontext.DefaultLookup))))
	}
	if err := requireInteractiveTerminal("setup sbx", "sbx_setup_terminal"); err != nil {
		return err
	}
	name := args[0]
	if !sbxhelper.ValidName(name) {
		return NewUsageError("%q is not a sandbox name (letters, digits, '.', '_' and '-')", name)
	}
	env := llmcontext.DefaultLookup
	binary, err := sbxExecutable()
	if err != nil {
		return NewInternalError("setup sbx: cannot find the keylatch program: %v", err)
	}
	out := c.OutOrStdout()
	s := &sbxSetup{
		out:      out,
		in:       bufio.NewReader(c.InOrStdin()),
		name:     name,
		dir:      sbxhelper.Dir(paths.ConfigDir(env), name),
		binary:   binary,
		github:   newGitHubSetup(c, out, githubapp.Config{}, false),
		sbx:      runSBX,
		approve:  approveSBXPass,
		policy:   sbxMintPolicy,
		allow:    func(ctx context.Context, repo string) error { return allowRepoInPolicy(ctx, out, repo) },
		platform: presence.PlatformAvailable,
		issue: func(_ context.Context, repo, approval string) (string, string, error) {
			return issueSBXToken(env, name, repo, approval)
		},
		revoke: func(_ context.Context, keep string) error { return revokeSBXTokens(env, name, keep) },
		listen: sbxGatewayListen,
	}
	return s.run(c.Context())
}

// sbxSetup is the plan of `setup sbx` and what it needs from outside.
type sbxSetup struct {
	out    io.Writer
	in     *bufio.Reader
	name   string
	dir    string
	binary string
	github *githubSetup

	// sbx runs the Docker Sandboxes command and returns its standard output.
	sbx func(ctx context.Context, timeout time.Duration, args ...string) (string, error)
	// approve asks the person to allow the pass; the text is what they read.
	// It returns how they approved, the presence method.
	approve func(ctx context.Context, summary string) (method string, err error)
	// policy is the gateway's GitHub mint policy, nil when it has none.
	policy func() *config.GitHubAppMintPolicy
	// allow makes that policy list repo, asking for approval of the change.
	allow func(ctx context.Context, repo string) error
	// platform reports that an approval can be backed by the platform's own
	// confirmation (polkit, Touch ID, Windows Hello).
	platform func() bool
	// issue makes the gateway token limited to repo, records how it was
	// approved, and returns it and its id.
	issue func(ctx context.Context, repo, approval string) (jwt, id string, err error)
	// revoke ends the sandbox's gateway tokens other than keep ("" ends all).
	revoke func(ctx context.Context, keep string) error
	listen func() string
	client *http.Client
	// repos lists the repositories GitHub gave access to; nil means ask the
	// connection through github.
	repos func(ctx context.Context) ([]string, error)

	screen  *sbxScreen
	lastErr error
}

// sbxScreen prints the progress lines and reads the answers. The engine's own
// failure is printed by the caller, so the closing text can come first.
type sbxScreen struct {
	out   io.Writer
	in    *bufio.Reader
	reach string
}

func (s *sbxScreen) Progress(m onboarding.Mark, line string) {
	switch {
	case m == onboarding.MarkWorking || line == "":
	case m == onboarding.MarkFailed:
	case line == sbxReachLine:
		fmt.Fprintf(s.out, "  %s  The sandbox can reach %s\n", m, s.reach)
	default:
		fmt.Fprintf(s.out, "  %s  %s\n", m, line)
	}
}

// Ask prints the prompt and reads one line.
func (s *sbxScreen) Ask(_ context.Context, prompt string, _ []string) (string, error) {
	fmt.Fprint(s.out, prompt)
	line, err := s.in.ReadString('\n')
	if err != nil && line == "" {
		return "", onboarding.ErrInputRequired
	}
	return strings.TrimSpace(line), nil
}

func (s *sbxScreen) Secret(context.Context, string) (string, error) {
	return "", onboarding.ErrInputRequired
}

func (s *sbxSetup) plan() onboarding.Plan {
	return onboarding.Plan{
		Path: onboarding.PathSBX,
		Checks: []onboarding.Check{
			{ID: "sbx-sandbox", OK: fmt.Sprintf("Found the sandbox %q", s.name), Test: s.found},
			{ID: "github-connection", OK: "GitHub is connected", Test: s.github.stored, Fix: s.connectGitHub},
			{ID: "gateway", Test: s.gatewayUp},
			{ID: "sbx-pass", Test: s.passWorks, Fix: s.givePass},
		},
		Prove: []onboarding.Check{{ID: "sbx-reach", OK: sbxReachLine, Test: s.reach}},
	}
}

// sbxHostOS is the system sbx setup runs on; tests replace it.
var sbxHostOS = runtime.GOOS

func (s *sbxSetup) run(ctx context.Context) error {
	if sbxHostOS == "windows" {
		return s.finish(onboarding.Outcome{State: onboarding.StateFailed, Failed: onboarding.ErrSbxUnsupported})
	}
	s.screen = &sbxScreen{out: s.out, in: s.in}
	s.github.screen = &githubScreen{out: s.out}
	fmt.Fprintln(s.out)
	return s.finish(onboarding.Run(ctx, s.plan(), s.screen))
}

func (s *sbxSetup) finish(out onboarding.Outcome) error {
	switch out.State {
	case onboarding.StateFinished:
		fmt.Fprint(s.out, "\nFinished.\n")
		return nil
	case onboarding.StateSaved:
		fmt.Fprint(s.out, "Saved, not tested yet.\n")
	}
	next := strings.ReplaceAll(out.Failed.Next, "<sandbox>", s.name)
	fmt.Fprintf(s.out, "  %s  %s\n", onboarding.MarkFailed, out.Failed.Message)
	switch {
	case errors.Is(out.Failed, onboarding.ErrSbxCallers):
		fmt.Fprint(s.out, s.callersChange())
	case errors.Is(out.Failed, onboarding.ErrSbxPolicy) && out.Failed.Cause != nil:
		fmt.Fprintf(s.out, "Why: %s\n", terminalSafe(out.Failed.Cause.Error()))
	}
	fmt.Fprintf(s.out, "Next: %s\n", next)
	code := exitcode.OperationFailed
	if errors.Is(out.Failed, onboarding.ErrCancelled) {
		code = exitcode.UserError
	}
	return reported(code, nil)
}

func (s *sbxSetup) found(ctx context.Context) error {
	names, err := s.sbx(ctx, sbxQuick, "ls", "-q")
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			return onboarding.ErrSbxMissing
		}
		return onboarding.ErrCheckFailed.With(err)
	}
	if !slices.Contains(strings.Fields(names), s.name) {
		return onboarding.ErrSbxNotFound
	}
	return nil
}

// connectGitHub starts `setup github` inside this run, as `setup github` would.
func (s *sbxSetup) connectGitHub(ctx context.Context, a onboarding.Asker) error {
	if !githubBrowserAvailable() {
		fmt.Fprintf(s.out, "Run this on a computer with a web browser.\nOr follow the steps in %s\n", githubGuide)
		return onboarding.ErrGitHubNotConnected
	}
	return s.github.connect(ctx, a)
}

func (s *sbxSetup) endpoint() (string, error) { return sbxhelper.Endpoint(s.listen()) }

func (s *sbxSetup) gatewayUp(ctx context.Context) error {
	ep, err := s.endpoint()
	if err != nil {
		return failureToStep(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(ep, "/mint/github")+"/health", nil)
	if err != nil {
		return onboarding.ErrGatewayNotRunning
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return onboarding.ErrGatewayNotRunning
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return onboarding.ErrGatewayNotRunning
	}
	return nil
}

func (s *sbxSetup) httpClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// failureToStep turns what the helper reports into the catalogue.
func failureToStep(err error) error {
	var f *sbxhelper.Failure
	if !errors.As(err, &f) {
		return onboarding.ErrCheckFailed.With(err)
	}
	switch f.Kind {
	case sbxhelper.KindPass:
		return onboarding.ErrSbxPassMissing.With(err)
	case sbxhelper.KindGateway:
		return onboarding.ErrGatewayNotRunning.With(err)
	case sbxhelper.KindPolicy:
		return onboarding.ErrSbxPolicy.With(err)
	}
	return onboarding.ErrCheckFailed.With(err)
}

// passWorks passes when the sandbox has a registered pass that the gateway
// still honors for its repository. It asks for a real token the way the helper
// does and drops it.
func (s *sbxSetup) passWorks(ctx context.Context) error {
	s.lastErr = s.checkPass(ctx)
	return s.lastErr
}

func (s *sbxSetup) checkPass(ctx context.Context) error {
	grant, err := sbxhelper.Read(s.dir, s.name)
	if err != nil {
		return failureToStep(err)
	}
	listed, err := s.sbx(ctx, sbxQuick, "secret", "ls", "--sandbox", s.name, "--service", "github")
	if err != nil {
		return onboarding.ErrCheckFailed.With(err)
	}
	if !strings.Contains(strings.ToLower(listed), "github") {
		return onboarding.ErrSbxPassMissing
	}
	ep, err := s.endpoint()
	if err != nil {
		return failureToStep(err)
	}
	if _, err := sbxhelper.Fetch(ctx, s.client, ep, s.name, grant); err != nil {
		return failureToStep(err)
	}
	return nil
}

func (s *sbxSetup) repositories(ctx context.Context) ([]string, error) {
	if s.repos != nil {
		return s.repos(ctx)
	}
	return s.github.repositories(ctx)
}

// givePass is the two questions: which repository, and whether to allow it.
// It then makes the gateway token, writes the helper and registers it. Whatever
// it made is undone when a later step fails.
func (s *sbxSetup) givePass(ctx context.Context, asker onboarding.Asker) error {
	// Only a missing or stale pass is repaired here; any other failure of the
	// check belongs to the person.
	if s.lastErr != nil && !errors.Is(s.lastErr, onboarding.ErrSbxPassMissing) {
		return s.lastErr
	}
	// Say what to change before the person is asked anything.
	if !s.canMint(s.platform()) {
		return onboarding.ErrSbxCallers
	}
	repos, err := s.repositories(ctx)
	if err != nil {
		return onboarding.ErrConnectRetry.With(err)
	}
	if len(repos) == 0 {
		return onboarding.ErrGitHubNoRepos
	}
	fmt.Fprint(s.out, "\n1 of 2  Which repository may it use?\n")
	repo, err := s.chooseRepository(ctx, asker, repos)
	if err != nil {
		return err
	}
	if err := s.ensureAllowed(ctx, repo); err != nil {
		return err
	}
	fmt.Fprintf(s.out, "\n2 of 2  Keylatch will give Docker Sandboxes a GitHub pass for %s only.\n"+
		"Each pass lasts one hour. The agent in the sandbox does not see it.\n"+
		"Keylatch cannot check each request the sandbox makes with it.\n", repo)
	summary := fmt.Sprintf("Give the Docker Sandbox %q a GitHub pass for %s only. With it the sandbox can read and change code and pull requests in that repository. Each pass lasts one hour, and the right to ask for passes stays on this computer for up to 30 days while it is used. Keylatch cannot check or record each request the sandbox makes with a pass.", s.name, repo)
	method, err := s.approve(ctx, summary)
	if err != nil {
		return onboarding.ErrSbxNotApproved.With(err)
	}
	// An approval at the terminal alone is accepted only if the policy says so.
	if !s.canMint(strings.HasPrefix(method, "tty+")) {
		return onboarding.ErrSbxCallers
	}

	jwt, id, err := s.issue(ctx, repo, method)
	if err != nil {
		return onboarding.ErrSbxRegisterFailed.With(err)
	}
	undo := func() {
		_ = s.revoke(context.WithoutCancel(ctx), "") // ends the new token and any older one
		_ = sbxhelper.Remove(s.dir)
	}
	helper, err := sbxhelper.Write(s.dir, sbxhelper.Grant{Repository: repo, Token: jwt}, s.binary)
	if err != nil {
		undo()
		return onboarding.ErrSbxRegisterFailed.With(err)
	}
	command, err := sbxhelper.Command(helper)
	if err != nil {
		undo()
		return onboarding.ErrSbxRegisterFailed.With(err)
	}
	if _, err := s.sbx(ctx, sbxSlow, "secret", "set", "github", "--sandbox", s.name, "--command", command, "--refresh", sbxRefresh, "--no-input"); err != nil {
		undo()
		return onboarding.ErrSbxRegisterFailed.With(err)
	}
	// The earlier token of this sandbox is no longer used.
	if err := s.revoke(ctx, id); err != nil {
		fmt.Fprintf(s.out, "  %s  An older GitHub pass for this sandbox could not be ended. Run: keylatch gateway token revoke %s%s\n", onboarding.MarkFailed, sbxActor, s.name)
	}
	fmt.Fprintln(s.out)
	return nil
}

// reach asks GitHub from inside the sandbox for the repository's push
// advertisement, a read-only request that GitHub answers 401 without a
// credential even for a public repository, so a 200 shows the sandbox tool
// put the pass into the request. A plain git ls-remote would prove nothing for
// a public repository.
func (s *sbxSetup) reach(ctx context.Context) error {
	grant, err := sbxhelper.Read(s.dir, s.name)
	if err != nil {
		return failureToStep(err)
	}
	s.screen.reach = grant.Repository
	url := "https://github.com/" + grant.Repository + ".git/info/refs?service=git-receive-pack"
	status, err := s.sbx(ctx, sbxSlow, "exec", s.name, "--", "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", url)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 127 {
		return onboarding.ErrSbxNoCurl
	}
	if err != nil || strings.TrimSpace(status) != "200" {
		return onboarding.ErrSbxNotReached.With(err)
	}
	return nil
}

// repositories lists the repositories every installation of the stored
// connection reaches, sorted.
func (g *githubSetup) repositories(ctx context.Context) ([]string, error) {
	tmpl, err := g.template()
	if err != nil {
		return nil, err
	}
	owners, err := g.owners(ctx, tmpl.Category)
	if err != nil {
		return nil, err
	}
	var all []string
	for _, owner := range owners {
		strategy, err := mintsession.LoadGitHubApp(ctx, g.store, githubNamespace, tmpl.Category, githubConnection, owner+"/", g.apiBase())
		if err != nil {
			return nil, err
		}
		repos, err := githubapp.ListRepos(ctx, strategy, githubapp.API{Base: g.apiBase(), HTTP: g.cfg.HTTP})
		if err != nil {
			return nil, err
		}
		all = append(all, repos...)
	}
	slices.Sort(all)
	return slices.Compact(all), nil
}

// approveSBXPass asks the person to allow the pass and checks that the answer
// covers the text they read.
func approveSBXPass(ctx context.Context, summary string) (string, error) {
	proof, err := requirePresence(ctx, presence.ActionGatewayToken, "%s", summary)
	if err != nil {
		return "", err
	}
	if !proof.Covers(presence.ActionGatewayToken, summary) {
		return "", NewSecurityBlock("the approval does not cover this pass")
	}
	return proof.Method, nil
}

// sbxMintPolicy is the operator's mint policy of the gateway's GitHub
// connection, or nil.
func sbxMintPolicy() *config.GitHubAppMintPolicy {
	cfg, err := operatorConfig()
	if err != nil {
		return nil
	}
	return githubAppMintPolicy(cfg, settingsFromConfig(cfg).GitHubMint)
}

// issueSBXToken makes the gateway token of a sandbox: limited to the one
// repository, valid for an hour and renewed by use. The limit is part of the
// signed token; it cannot be widened by renewing it or by editing the store.
func issueSBXToken(env llmcontext.Lookup, name, repo, approval string) (jwt, id string, err error) {
	caller := callerkind.Local(env, interactiveStdin()).Kind
	if caller == callerkind.Agent {
		return "", "", errors.New("an agent session cannot make a GitHub pass")
	}
	key, err := LoadGatewaySigningKey(env, false)
	if err != nil {
		return "", "", err
	}
	defer clear(key)
	jwt, t, err := token.Mint(token.TokenSpec{
		Actor:        sbxActor + name,
		Capabilities: []string{token.MintRepositoryCapability},
		Repositories: []string{repo},
		Approval:     approval,
		TTL:          token.MaxTTL,
		RenewUntil:   time.Now().Add(sbxPassWindow),
		Caller:       caller,
		StorePath:    paths.GatewayTokens(env),
		SigningKey:   key,
	})
	if err != nil {
		return "", "", err
	}
	return jwt, t.ID, nil
}

// revokeSBXTokens ends every active gateway token of the sandbox except keep.
func revokeSBXTokens(env llmcontext.Lookup, name, keep string) error {
	storePath := paths.GatewayTokens(env)
	matches, err := token.Find(sbxActor+name, storePath)
	if err != nil {
		if errors.Is(err, token.ErrTokenNotFound) {
			return nil
		}
		return err
	}
	key, err := LoadGatewaySigningKey(env, false)
	if err != nil {
		return err
	}
	defer clear(key)
	var errs []error
	for _, t := range matches {
		if t.ID != keep {
			errs = append(errs, token.Revoke(t.ID, storePath, key))
		}
	}
	return errors.Join(errs...)
}

// runSBX runs the Docker Sandboxes command and returns what it printed. What
// it prints on standard error is dropped: it can name paths and secrets.
func runSBX(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, sbxBinary, args...)
	var stdout bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, n: 1 << 20}
	err := cmd.Run()
	return stdout.String(), err
}

// limitedWriter drops what goes beyond n bytes.
type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > l.n {
		p = p[:l.n]
	}
	l.n -= len(p)
	if _, err := l.w.Write(p); err != nil {
		return 0, err
	}
	return n, nil
}
