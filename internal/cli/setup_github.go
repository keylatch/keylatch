package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/broker/strategies"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/githubapp"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/mintsession"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/registry"
)

const (
	githubConnection = "github-app"
	githubNamespace  = "default"
	// githubGuide is where the steps for a computer without a browser are.
	githubGuide = "https://keylatch.dev/docs/guides/vm-github-access"
	// connectedLine stands for the success line, which names the account and
	// the repository count and is only known once the repositories were tried.
	connectedLine = "\x00connected"
	// maxSummaryRepos is how many repositories the approval text names.
	maxSummaryRepos = 10
)

// githubBrowserAvailable reports whether a browser can open on this computer.
// Replaced in tests.
var githubBrowserAvailable = func() bool {
	// Over SSH a browser would open on the other computer, not here.
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return false
	}
	switch runtime.GOOS {
	case "darwin", "windows":
		return true
	}
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false
	}
	_, err := exec.LookPath("xdg-open")
	return err == nil
}

func newSetupGitHubCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "github",
		Short: "Connect a GitHub App for your repositories",
		Long: `Connect GitHub once. Your browser opens on GitHub, where you press "Create GitHub
App" and then choose the repositories your agents may use. Keylatch keeps the
App's private key in your vault; it is never written to a file, printed or put
in a command.

The App is yours and asks for the least it needs: read and write on contents
and pull requests, read on metadata, nothing else, and no webhook. Each
repository is tried with a short-lived token that is revoked at once.

An App that belongs to your own account can be installed on your own account
only. For repositories of an organization, run this as an organization owner
with --org so the organization owns the App.

Run it yourself in a terminal on a computer with a web browser. If GitHub is
already connected, nothing is replaced unless you pass --replace.`,
		Example: `  keylatch setup github
  keylatch setup github --org acme`,
		Args: cobra.NoArgs,
		RunE: runSetupGitHub,
	}
	cmd.Flags().String("org", "", "create the App under this GitHub organization (you must be an owner)")
	cmd.Flags().Bool("replace", false, "connect a new App in place of the stored connection (asks for your approval)")
	return cmd
}

func runSetupGitHub(c *cobra.Command, _ []string) error {
	if llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
		RecordPresenceRefusal(c.Context(), presence.ActionBindingChange)
		return withExitCode(exitcode.SecurityBlock, onboarding.ErrAgentSession.With(errors.New(setupSecurityBlockMessage(llmcontext.DefaultLookup))))
	}
	if err := requireInteractiveTerminal("setup github", "github_setup_terminal"); err != nil {
		return err
	}
	org, _ := c.Flags().GetString("org")
	if org != "" && !githubapp.ValidOrg(org) {
		return NewUsageError("--org %q is not a GitHub organization name", org)
	}
	replace, _ := c.Flags().GetBool("replace")
	out := c.OutOrStdout()
	if !githubBrowserAvailable() {
		fmt.Fprintf(out, "Run this on a computer with a web browser.\nOr follow the steps in %s\n", githubGuide)
		return reported(exitcode.UserError, nil)
	}
	return newGitHubSetup(c, out, githubapp.Config{Org: org}, replace).run(c.Context())
}

// newGitHubSetup is the plan of `setup github` wired to the terminal.
func newGitHubSetup(c *cobra.Command, out io.Writer, cfg githubapp.Config, replace bool) *githubSetup {
	return &githubSetup{
		out:     out,
		store:   newDispatchedStore(loadCLIConfig(c), llmcontext.DefaultLookup),
		cfg:     cfg,
		replace: replace,
		approve: approveGitHubApp,
		open:    func(u string) (func(), error) { return openBrowser(u) },
	}
}

func approveGitHubApp(ctx context.Context, summary string) error {
	proof, err := requirePresence(ctx, presence.ActionBindingChange, "%s", summary)
	if err != nil {
		return err
	}
	if !proof.Covers(presence.ActionBindingChange, summary) {
		return NewSecurityBlock("the approval does not cover this connection")
	}
	return nil
}

// githubSetup is the plan of `setup github` and what it needs from outside.
type githubSetup struct {
	out     io.Writer
	store   connections.Store
	cfg     githubapp.Config
	approve func(ctx context.Context, summary string) error
	open    func(startURL string) (cleanup func(), err error)
	// replace connects a new App even though one is stored.
	replace bool

	screen *githubScreen
	// hadOld is set when a stored connection is to be replaced; replaced when
	// the new one is in.
	hadOld   bool
	replaced bool
	old      *snapshot
}

// githubScreen prints the progress lines. The engine's own failure line is
// not printed here: run prints it after the closing text.
type githubScreen struct {
	out       io.Writer
	connected string
}

func (s *githubScreen) Progress(m onboarding.Mark, line string) {
	switch {
	case m == onboarding.MarkWorking || line == "":
	case line == connectedLine:
		if s.connected == "" {
			s.connected = "GitHub is connected"
		}
		fmt.Fprintf(s.out, "  %s  %s\n", m, s.connected)
	default:
		fmt.Fprintf(s.out, "  %s  %s\n", m, line)
	}
}

// problem prints a line that does not stop the run.
func (s *githubScreen) problem(line string) {
	fmt.Fprintf(s.out, "  %s  %s\n", onboarding.MarkFailed, line)
}

func (s *githubScreen) Ask(context.Context, string, []string) (string, error) {
	return "", onboarding.ErrInputRequired
}

func (s *githubScreen) Secret(context.Context, string) (string, error) {
	return "", onboarding.ErrInputRequired
}

func (g *githubSetup) plan() onboarding.Plan {
	return onboarding.Plan{
		Path: onboarding.PathGitHub,
		Checks: []onboarding.Check{{
			ID:   "github-connection",
			Test: g.stored,
			Fix:  g.connect,
		}},
		Prove: []onboarding.Check{{
			ID:   "github-repositories",
			OK:   connectedLine,
			Test: g.prove,
		}},
	}
}

func (g *githubSetup) run(ctx context.Context) error {
	g.screen = &githubScreen{out: g.out}
	if g.cfg.Org != "" && !g.replace && g.exists(ctx) == nil {
		return g.refuseOrg(ctx)
	}
	fmt.Fprintln(g.out)
	out := onboarding.Run(ctx, g.plan(), g.screen)
	switch out.State {
	case onboarding.StateFinished:
		fmt.Fprint(g.out, "\nFinished.\n")
		return nil
	case onboarding.StateSaved:
		if errors.Is(out.Failed, onboarding.ErrGitHubPartial) {
			fmt.Fprint(g.out, "Saved, but not everything works.\n")
		} else {
			fmt.Fprint(g.out, "Saved, not tested yet.\n")
		}
	}
	fmt.Fprintf(g.out, "  %s  %s\nNext: %s\n", onboarding.MarkFailed, out.Failed.Message, out.Failed.Next)
	code := exitcode.OperationFailed
	if errors.Is(out.Failed, onboarding.ErrCancelled) {
		code = exitcode.UserError
	}
	return reported(code, nil)
}

func (g *githubSetup) template() (registry.ConnectionTemplate, error) {
	tmpl, err := registry.Get(githubConnection)
	if err != nil {
		return tmpl, onboarding.ErrProviderUnknown.With(err)
	}
	return tmpl, nil
}

func (g *githubSetup) apiBase() string {
	if g.cfg.APIBase == "" {
		return strategies.DefaultGitHubAPIBase
	}
	return g.cfg.APIBase
}

// stored passes when a github-app connection exists, or, when it is being
// replaced, once the new one is in. It never looks at what is in it.
func (g *githubSetup) stored(ctx context.Context) error {
	if g.replace && !g.replaced {
		return onboarding.ErrGitHubNotConnected
	}
	return g.exists(ctx)
}

// exists reports whether a github-app connection is in the vault.
func (g *githubSetup) exists(ctx context.Context) error {
	if _, err := connections.Load(ctx, githubNamespace, githubConnection, g.store); err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return onboarding.ErrGitHubNotConnected
		}
		return onboarding.ErrVaultLocked.With(err)
	}
	return nil
}

func (g *githubSetup) connect(ctx context.Context, _ onboarding.Asker) (retErr error) {
	if _, err := g.template(); err != nil {
		return err
	}
	// Do not make an App the vault cannot take: settle the vault first.
	switch err := g.exists(ctx); {
	case err == nil && !g.replace:
		return nil
	case err == nil:
		snap, serr := g.snapshot(ctx)
		if serr != nil {
			return onboarding.ErrVaultLocked.With(serr)
		}
		defer snap.wipe()
		g.old = snap
		g.hadOld = true
	case !errors.Is(err, onboarding.ErrGitHubNotConnected):
		return err
	}
	fmt.Fprint(g.out, "Your browser will open. On GitHub:\n"+
		"  1. Press \"Create GitHub App\".\n"+
		"  2. Choose the repositories your agents may use, then press \"Install\".\n\n"+
		"Waiting for GitHub...\n")

	cfg := g.cfg
	var cleanup func()
	cfg.Open = func(u string) error {
		var err error
		cleanup, err = g.open(u)
		return err
	}
	cfg.ShowURL = func(u string) { fmt.Fprintf(g.out, "To open the page in your browser, go to:\n  %s\n", u) }
	res, err := githubapp.Create(ctx, cfg)
	if cleanup != nil {
		cleanup()
	}
	if err != nil {
		if ae, ok := errors.AsType[*githubapp.AppError](err); ok {
			g.appLeft(ae.Slug, ae.SettingsURL)
		}
		return githubError(err)
	}
	defer res.Zero()
	defer func() {
		if retErr != nil {
			g.appLeft(res.Slug, res.SettingsURL)
		}
	}()

	for _, p := range res.Skipped {
		g.screen.problem(p.Repo + ": " + p.Reason)
	}
	summary := githubApprovalSummary(res)
	if g.hadOld {
		summary = "Replace the stored GitHub connection. " + summary
	}
	if err := g.approve(ctx, summary); err != nil {
		return onboarding.ErrGitHubNotApproved.With(err)
	}

	if g.hadOld {
		if err := connections.Delete(ctx, githubConnection, "", githubNamespace, g.store); err != nil {
			g.putBack(ctx)
			return onboarding.ErrGitHubFailed.With(err)
		}
	}
	fields := map[string][]byte{"app_id": []byte(res.AppID), "private_key": res.Key}
	for _, in := range res.Installations {
		fields["installation_"+in.Owner] = []byte(fmt.Sprint(in.ID))
	}
	_, err = connections.Connect(ctx, githubConnection, connections.ConnectOptions{
		Namespace:      githubNamespace,
		NonInteractive: true,
		Fields:         fields,
	}, g.store)
	if err != nil {
		if errors.Is(err, connections.ErrConnectionExists) {
			return onboarding.ErrGitHubExists
		}
		if g.hadOld {
			// The stored connection was taken away to make room: put it back.
			g.putBack(ctx)
			return onboarding.ErrConnectVerifyFailed.With(err)
		}
		// Another process made a connection meanwhile: leave everything, since
		// what is stored may be theirs, and say so.
		if g.exists(ctx) == nil {
			g.screen.problem("Another connection to GitHub appeared while this one was saved. Check it with: keylatch connection show github-app")
			return onboarding.ErrGitHubExists
		}
		// Nothing else owns it, so take back whatever was written, key first.
		if derr := connections.Delete(ctx, githubConnection, "", githubNamespace, g.store); derr != nil {
			g.screen.problem("Part of the new connection may remain in the vault. Remove it with: keylatch connection remove github-app")
		}
		return onboarding.ErrConnectVerifyFailed.With(err)
	}
	g.replaced = true
	return nil
}

// printable drops what could rewrite the terminal from text GitHub supplied.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// shorten makes text from GitHub safe and at most 60 characters.
func shorten(s string) string {
	s = printable(s)
	if r := []rune(s); len(r) > 60 {
		return string(r[:60]) + "..."
	}
	return s
}

// appLeft tells the person the App is still on GitHub.
func (g *githubSetup) appLeft(slug, settings string) {
	g.screen.problem(fmt.Sprintf("The GitHub App %q was created and is still on GitHub. Delete it at %s if you do not want it.", printable(slug), printable(settings)))
}

// githubApprovalSummary is what the person approves: whose App it is, what it
// may do and where it reaches, so an App that is not theirs stands out.
func githubApprovalSummary(res *githubapp.Result) string {
	var repos []string
	for _, in := range res.Installations {
		repos = append(repos, in.Repos...)
	}
	shown := repos
	if len(shown) > maxSummaryRepos {
		shown = shown[:maxSummaryRepos]
	}
	var perms []string
	for _, k := range slices.Sorted(maps.Keys(res.Permissions)) {
		perms = append(perms, k+"="+res.Permissions[k])
	}
	name := fmt.Sprintf("%q", shorten(res.Name))
	if res.Name != res.AskedName {
		name += fmt.Sprintf(" (Keylatch asked for %q)", shorten(res.AskedName))
	}
	s := fmt.Sprintf("Save the GitHub App %s (%s, App ID %s), owned by the GitHub account %q (%s), as the connection %s, with its private key. Permissions: %s. It reaches %d repositories: %s",
		name, shorten(res.Slug), res.AppID, shorten(res.Owner), shorten(res.OwnerType), githubConnection,
		strings.Join(perms, ", "), len(repos), printable(strings.Join(shown, ", ")))
	if len(repos) > len(shown) {
		s += fmt.Sprintf(" and %d more", len(repos)-len(shown))
	}
	return s
}

func githubError(err error) error {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return onboarding.ErrCancelled
	case errors.Is(err, githubapp.ErrTimeout):
		return onboarding.ErrGitHubTimeout
	case errors.Is(err, githubapp.ErrNotInstalled):
		return onboarding.ErrGitHubNotInstalled
	case errors.Is(err, githubapp.ErrNoRepositories):
		return onboarding.ErrGitHubNoRepos
	}
	return onboarding.ErrGitHubFailed.With(err)
}

// owners returns the accounts the stored connection is installed on.
func (g *githubSetup) owners(ctx context.Context, category string) ([]string, error) {
	prefix := connections.ConfigFieldPath(githubNamespace, category, githubConnection, "installation_")
	entries, err := g.store.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	var owners []string
	for _, e := range entries {
		if owner, ok := strings.CutPrefix(e.Path, prefix); ok && owner != "" {
			owners = append(owners, owner)
		}
	}
	slices.Sort(owners)
	return owners, nil
}

// prove tries every repository of every account through the stored
// connection, the way the gateway will, and reports the ones that fail.
func (g *githubSetup) prove(ctx context.Context) error {
	tmpl, err := g.template()
	if err != nil {
		return err
	}
	owners, err := g.owners(ctx, tmpl.Category)
	if err != nil {
		return onboarding.ErrGitHubCannotCheck.With(err)
	}
	if len(owners) == 0 {
		return onboarding.ErrGitHubNotConnected
	}
	total, bad := 0, 0
	page := githubapp.InstallationsPage(g.cfg.WebBase, "", "")
	for i, owner := range owners {
		s, err := mintsession.LoadGitHubApp(ctx, g.store, githubNamespace, tmpl.Category, githubConnection, owner+"/", g.apiBase())
		if err != nil {
			return onboarding.ErrGitHubCannotCheck.With(err)
		}
		if i == 0 {
			login, kind := githubapp.API{Base: g.apiBase(), HTTP: g.cfg.HTTP}.AppOwner(ctx, s)
			page = githubapp.InstallationsPage(g.cfg.WebBase, login, kind)
		}
		rep, err := githubapp.Inspect(ctx, s, githubapp.API{Base: g.apiBase(), HTTP: g.cfg.HTTP})
		if err != nil {
			return onboarding.ErrGitHubCannotCheck.With(err)
		}
		for _, p := range rep.Bad {
			g.screen.problem(p.Repo + ": " + p.Reason)
		}
		total += len(rep.Good)
		bad += len(rep.Bad)
		if rep.Untested > 0 {
			g.screen.problem(fmt.Sprintf("%d more repositories of %s were not tested.", rep.Untested, owner))
		}
	}
	if total == 0 {
		return onboarding.ErrGitHubNoAccess
	}
	if bad > 0 {
		e := *onboarding.ErrGitHubPartial
		e.Message = fmt.Sprintf("%d of %d repositories work. Choose which repositories the App may use at %s, then run this again.", total, total+bad, page)
		return &e
	}
	noun := "repositories"
	if total == 1 {
		noun = "repository"
	}
	g.screen.connected = fmt.Sprintf("Connected as %s, %d %s", strings.Join(owners, ", "), total, noun)
	return nil
}

// reachable lists every repository the stored connection can reach, each
// tried with a short-lived token that is revoked at once.
func (g *githubSetup) reachable(ctx context.Context) ([]string, error) {
	tmpl, err := g.template()
	if err != nil {
		return nil, err
	}
	owners, err := g.owners(ctx, tmpl.Category)
	if err != nil {
		return nil, onboarding.ErrConnectRetry.With(err)
	}
	var repos []string
	for _, owner := range owners {
		s, err := mintsession.LoadGitHubApp(ctx, g.store, githubNamespace, tmpl.Category, githubConnection, owner+"/", g.apiBase())
		if err != nil {
			return nil, onboarding.ErrConnectRetry.With(err)
		}
		rep, err := githubapp.Inspect(ctx, s, githubapp.API{Base: g.apiBase(), HTTP: g.cfg.HTTP})
		if err != nil {
			return nil, onboarding.ErrConnectRetry.With(err)
		}
		repos = append(repos, rep.Good...)
	}
	slices.Sort(repos)
	return slices.Compact(repos), nil
}

// refuseOrg stops --org when a connection is stored, saying whose it is.
func (g *githubSetup) refuseOrg(ctx context.Context) error {
	who := "GitHub"
	if tmpl, err := g.template(); err == nil {
		if owners, err := g.owners(ctx, tmpl.Category); err == nil && len(owners) > 0 {
			who = strings.Join(owners, ", ")
		}
	}
	fmt.Fprintf(g.out, "  %s  GitHub is already connected as %s, so --org %s was not used.\nNext: keylatch setup github --org %s --replace\n",
		onboarding.MarkFailed, who, g.cfg.Org, g.cfg.Org)
	return reported(exitcode.UserError, nil)
}

// snapshot is every stored value of the connection, kept in memory so a
// replacement that fails can put it back.
type snapshot struct {
	paths  []string
	values map[string][]byte
	metas  map[string]backend.Meta
}

func (s *snapshot) wipe() {
	for _, v := range s.values {
		clear(v)
	}
}

func (g *githubSetup) snapshot(ctx context.Context) (*snapshot, error) {
	tmpl, err := g.template()
	if err != nil {
		return nil, err
	}
	prefix := githubConnectionPrefix(tmpl.Category)
	entries, err := g.store.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	s := &snapshot{values: map[string][]byte{}, metas: map[string]backend.Meta{}}
	for _, e := range entries {
		v, m, err := g.store.Get(ctx, e.Path)
		if err != nil {
			s.wipe()
			return nil, err
		}
		s.paths = append(s.paths, e.Path)
		s.values[e.Path], s.metas[e.Path] = v, m
	}
	return s, nil
}

func githubConnectionPrefix(category string) string {
	return githubNamespace + "/" + category + "/" + githubConnection + "/"
}

// putBack removes whatever the failed replacement wrote and writes the old
// connection again, then says which of the two the person has.
func (g *githubSetup) putBack(ctx context.Context) {
	// The run may have been stopped; the old connection is restored anyway.
	ctx = context.WithoutCancel(ctx)
	failed := connections.Delete(ctx, githubConnection, "", githubNamespace, g.store) != nil
	for _, p := range g.old.paths {
		if g.store.Set(ctx, p, g.old.values[p], g.old.metas[p]) != nil {
			failed = true
		}
	}
	if failed {
		g.screen.problem("The new connection was not saved and the old one could not be put back completely. Connect again with: keylatch setup github --replace")
		return
	}
	g.screen.problem("The new connection was not saved. The old one is back as it was.")
}
