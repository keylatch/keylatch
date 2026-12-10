package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/broker/strategies"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/githubapp"
	"github.com/keylatch/keylatch/internal/githubapp/githubapptest"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/mintsession"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/testutil"
)

type memVault struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (v *memVault) Get(_ context.Context, p string) ([]byte, backend.Meta, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	b, ok := v.m[p]
	if !ok {
		return nil, backend.Meta{}, backend.ErrNotFound
	}
	return append([]byte(nil), b...), backend.Meta{Path: p}, nil
}

func (v *memVault) Set(_ context.Context, p string, b []byte, _ backend.Meta) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.m[p] = append([]byte(nil), b...)
	return nil
}

func (v *memVault) List(_ context.Context, prefix string) ([]backend.Entry, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []backend.Entry
	for p := range v.m {
		if strings.HasPrefix(p, prefix) {
			out = append(out, backend.Entry{Meta: backend.Meta{Path: p}, Exists: true})
		}
	}
	return out, nil
}

func (v *memVault) Delete(_ context.Context, p string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.m, p)
	return nil
}

type githubRig struct {
	fake  *githubapptest.Fake
	vault *memVault
	out   *bytes.Buffer
	g     *githubSetup
	asked []string
}

func newGitHubRig(t *testing.T, repos ...string) *githubRig {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("KEYLATCH_CONFIG_DIR", filepath.Join(home, "cfg"))
	testutil.ClearLLMSessionEnv(t)
	require.NoError(t, registry.InitFromConfig(context.Background(), llmcontext.DefaultLookup))

	f := githubapptest.New(t)
	if len(repos) == 0 {
		repos = []string{"octo/app", "octo/tools"}
	}
	f.OnInstalled = func() { f.AddInstall(githubapptest.Install{ID: 7, Login: "octo", Repos: repos}) }
	r := &githubRig{fake: f, vault: &memVault{m: map[string][]byte{}}, out: &bytes.Buffer{}}
	r.g = &githubSetup{
		out:   r.out,
		store: r.vault,
		cfg:   githubapp.Config{WebBase: f.URL, APIBase: f.URL, PollEvery: 10 * time.Millisecond, Timeout: 5 * time.Second},
		approve: func(_ context.Context, summary string) error {
			r.asked = append(r.asked, summary)
			return nil
		},
		open: func(u string) (func(), error) { return func() {}, f.Open(u) },
	}
	return r
}

const successScreen = `
Your browser will open. On GitHub:
  1. Press "Create GitHub App".
  2. Choose the repositories your agents may use, then press "Install".

Waiting for GitHub...
  ok  Connected as octo, 2 repositories

Finished.
`

func TestSetupGitHubConnectsWithoutQuestions(t *testing.T) {
	r := newGitHubRig(t)
	require.NoError(t, r.g.run(context.Background()))
	assert.Equal(t, successScreen, r.out.String())

	// The connection has the fields the github-app code reads.
	get := func(p string) string { return string(r.vault.m["default/code-hosting/github-app/"+p]) }
	assert.Equal(t, "4242", get("config/app_id"))
	assert.Equal(t, "7", get("config/installation_octo"))
	assert.Equal(t, r.fake.PEM, get("private_key"))
	assert.Contains(t, r.vault.m, "default/code-hosting/github-app/meta")

	// The existing github-app code mints a token from it.
	s, err := mintsession.LoadGitHubApp(context.Background(), r.vault, "default", "code-hosting", "github-app", "octo/app", r.fake.URL)
	require.NoError(t, err)
	tok, err := s.MintScoped(context.Background(), strategies.GitHubAppScope{Repository: "octo/app", Permissions: githubapp.Permissions}, time.Hour)
	require.NoError(t, err)
	tok.Zero()

	require.Len(t, r.asked, 1)
	assert.Contains(t, r.asked[0], "octo/app, octo/tools")
	for _, want := range []string{`"Keylatch fake"`, `owned by the GitHub account "octo" (User)`, "contents=write, metadata=read, pull_requests=write", "reaches 2 repositories"} {
		assert.Contains(t, r.asked[0], want)
	}
	assert.NotContains(t, r.asked[0], "PRIVATE KEY")
}

func TestSetupGitHubKeepsWhatIsNotFinishedOutOfOutputAndFiles(t *testing.T) {
	r := newGitHubRig(t)
	require.NoError(t, r.g.run(context.Background()))
	for _, secret := range []string{"PRIVATE KEY", githubapptest.ClientSecret, githubapptest.WebhookSecret} {
		assert.NotContains(t, r.out.String(), secret)
		for _, a := range r.asked {
			assert.NotContains(t, a, secret)
		}
	}
	_ = filepath.WalkDir(os.Getenv("HOME"), func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			b, _ := os.ReadFile(p)
			assert.NotContains(t, string(b), "PRIVATE KEY", p)
		}
		return nil
	})
}

func TestSetupGitHubDoesNotReplaceAConnection(t *testing.T) {
	r := newGitHubRig(t)
	require.NoError(t, r.g.run(context.Background()))
	before := map[string]string{}
	for k, v := range r.vault.m {
		before[k] = string(v)
	}
	posts := countRequests(r.fake, "POST /settings/apps/new")
	r.out.Reset()
	r.asked = nil

	require.NoError(t, r.g.run(context.Background()))
	assert.Equal(t, "\n  ok  Connected as octo, 2 repositories\n\nFinished.\n", r.out.String())
	assert.Equal(t, posts, countRequests(r.fake, "POST /settings/apps/new"), "a second App was started")
	assert.Empty(t, r.asked)
	for k, v := range r.vault.m {
		assert.Equal(t, before[k], string(v), k)
	}
}

func TestSetupGitHubDeclinedApprovalSavesNothing(t *testing.T) {
	r := newGitHubRig(t)
	r.g.approve = func(context.Context, string) error { return errors.New("no") }
	err := r.g.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Empty(t, r.vault.m)
	assert.Contains(t, r.out.String(), "Next: keylatch setup github")
	assert.NotContains(t, r.out.String(), "Saved, not tested yet")
	assert.NotContains(t, r.out.String(), "PRIVATE KEY")
}

func TestSetupGitHubReportsABadRepositoryAndKeepsGoing(t *testing.T) {
	r := newGitHubRig(t, "octo/app", "octo/broken", "octo/tools")
	r.fake.Bad["octo/broken"] = true
	err := r.g.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	out := r.out.String()
	assert.Contains(t, out, "  !!  octo/broken: GitHub did not give access.\n")
	assert.NotContains(t, out, "Finished")
	assert.Contains(t, out, "Saved, but not everything works.\n  !!  2 of 3 repositories work. Choose which repositories the App may use at "+r.fake.URL+"/settings/installations, then run this again.\nNext: keylatch setup github\n")
}

func TestSetupGitHubNothingChosenIsReported(t *testing.T) {
	r := newGitHubRig(t)
	r.fake.OnInstalled = func() { r.fake.AddInstall(githubapptest.Install{ID: 7, Login: "octo"}) }
	err := r.g.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Empty(t, r.vault.m)
	assert.Contains(t, r.out.String(), "Choose at least one when you install it.")
}

func TestSetupGitHubTimesOutWithOneNextStep(t *testing.T) {
	r := newGitHubRig(t)
	r.fake.NoCallback = true
	r.g.cfg.Timeout = 150 * time.Millisecond
	err := r.g.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Empty(t, r.vault.m)
	assert.Contains(t, r.out.String(), "  !!  GitHub did not answer within ten minutes, so nothing was saved.\nNext: keylatch setup github\n")
}

func TestSetupGitHubTellsWhenTheTestFailed(t *testing.T) {
	r := newGitHubRig(t)
	r.fake.Bad["octo/app"] = true
	r.fake.Bad["octo/tools"] = true
	err := r.g.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Contains(t, r.out.String(), "Saved, not tested yet.\n  !!  GitHub gave access to no repository.")
	assert.Contains(t, r.out.String(), "Next: keylatch setup github --replace\n")
	assert.Contains(t, r.vault.m, "default/code-hosting/github-app/meta")
}

func TestSetupGitHubRefusesAnAgentSessionBeforeAnything(t *testing.T) {
	r := newGitHubRig(t)
	t.Setenv("CLAUDECODE", "1")
	withInteractiveStdin(t, true)
	presencetest.Approve(t)
	_, err := runCLI(t, "setup", "github")
	assert.Equal(t, exitcode.SecurityBlock, githubExit(err))
	assert.Empty(t, r.fake.Requests)
	assert.Empty(t, r.vault.m)
}

func TestSetupGitHubNeedsATerminal(t *testing.T) {
	newGitHubRig(t)
	withInteractiveStdin(t, false)
	_, err := runCLI(t, "setup", "github")
	assertSecurityBlock(t, err)
}

func TestSetupGitHubWithoutABrowserSaysSo(t *testing.T) {
	newGitHubRig(t)
	withInteractiveStdin(t, true)
	prev := githubBrowserAvailable
	githubBrowserAvailable = func() bool { return false }
	t.Cleanup(func() { githubBrowserAvailable = prev })
	out, err := runCLI(t, "setup", "github")
	assert.Equal(t, exitcode.UserError, githubExit(err))
	assert.Equal(t, "Run this on a computer with a web browser.\nOr follow the steps in "+githubGuide+"\n", out)
}

func TestSetupGitHubRejectsABadOrganization(t *testing.T) {
	newGitHubRig(t)
	withInteractiveStdin(t, true)
	_, err := runCLI(t, "setup", "github", "--org", "../x")
	require.Error(t, err)
}

func TestSetupGitHubNeverAsksAQuestion(t *testing.T) {
	s := &githubScreen{}
	_, err := s.Ask(context.Background(), "?", nil)
	assert.Error(t, err)
	_, err = s.Secret(context.Background(), "?")
	assert.Error(t, err)
}

func githubExit(err error) int { return ReportError(NewRootCommand(), nil, err, io.Discard) }

func countRequests(f *githubapptest.Fake, line string) int {
	n := 0
	for _, r := range f.Requests {
		if r == line {
			n++
		}
	}
	return n
}

func TestSetupGitHubApprovalCountsEveryRepository(t *testing.T) {
	r := newGitHubRig(t, repoList("octo", 12)...)
	require.NoError(t, r.g.run(context.Background()))
	assert.Contains(t, r.asked[0], "reaches 12 repositories")
	assert.Contains(t, r.asked[0], "octo/r09 and 2 more")
	assert.NotContains(t, r.asked[0], "octo/r10")
}

func TestSetupGitHubSaysWhereADeclinedAppIs(t *testing.T) {
	r := newGitHubRig(t)
	r.g.approve = func(context.Context, string) error { return errors.New("no") }
	_ = r.g.run(context.Background())
	assert.Contains(t, r.out.String(), `The GitHub App "keylatch-fake" was created and is still on GitHub. Delete it at `+r.fake.URL+`/settings/apps/keylatch-fake if you do not want it.`)
}

func TestSetupGitHubRefusesAnAppThatIsNotWhatWasAsked(t *testing.T) {
	r := newGitHubRig(t)
	r.fake.ConvertPerms = map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read", "administration": "write"}
	err := r.g.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Empty(t, r.asked, "a stranger's App was offered for approval")
	assert.Empty(t, r.vault.m)
	assert.Contains(t, r.out.String(), "is still on GitHub")
}

func TestSetupGitHubSaysHowManyWereNotTested(t *testing.T) {
	r := newGitHubRig(t, repoList("octo", 130)...)
	require.NoError(t, r.g.run(context.Background()))
	assert.Contains(t, r.out.String(), "  !!  30 more repositories of octo were not tested.\n  ok  Connected as octo, 100 repositories\n")
}

// failingVault fails the write of one field, as a vault can, and may first
// make a connection the way another process would.
type failingVault struct {
	*memVault
	failOn     string
	intruder   string
	deleteFail bool
	// times is how many matching writes fail; 0 means all of them.
	times  int
	failed int
}

func (v *failingVault) Delete(ctx context.Context, p string) error {
	if v.deleteFail {
		return errors.New("vault delete failed")
	}
	return v.memVault.Delete(ctx, p)
}

func (v *failingVault) Set(ctx context.Context, p string, b []byte, m backend.Meta) error {
	if strings.HasSuffix(p, v.failOn) && (v.times == 0 || v.failed < v.times) {
		v.failed++
		if v.intruder != "" {
			v.m[v.intruder] = []byte("{}")
		}
		return errors.New("vault write failed")
	}
	return v.memVault.Set(ctx, p, b, m)
}

func TestSetupGitHubRollsBackItsOwnPartialWrite(t *testing.T) {
	r := newGitHubRig(t)
	r.g.store = &failingVault{memVault: r.vault, failOn: "config/app_id"}
	err := r.g.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Empty(t, r.vault.m)
}

func TestSetupGitHubRollBackKeepsAConnectionAnotherProcessMade(t *testing.T) {
	r := newGitHubRig(t)
	meta := "default/code-hosting/github-app/meta"
	r.g.store = &failingVault{memVault: r.vault, failOn: "config/app_id", intruder: meta}
	_ = r.g.run(context.Background())
	assert.Contains(t, r.vault.m, meta)
}

func repoList(owner string, n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("%s/r%02d", owner, i))
	}
	return out
}

func TestSetupGitHubFailedSaveLeavesNothingInEitherOrder(t *testing.T) {
	// Secrets first, metadata last: a failure on any write must leave nothing,
	// and the next run must not see a connection.
	for _, failOn := range []string{"private_key", "config/app_id", "config/installation_octo", "/meta"} {
		t.Run(failOn, func(t *testing.T) {
			r := newGitHubRig(t)
			r.g.store = &failingVault{memVault: r.vault, failOn: failOn}
			err := r.g.run(context.Background())
			assert.Equal(t, exitcode.OperationFailed, githubExit(err))
			assert.Empty(t, r.vault.m)
			assert.Error(t, r.g.stored(context.Background()))
		})
	}
}

func TestSetupGitHubSaysWhenTheVaultKeepsPartOfAFailedSave(t *testing.T) {
	r := newGitHubRig(t)
	r.g.store = &failingVault{memVault: r.vault, failOn: "config/app_id", deleteFail: true}
	_ = r.g.run(context.Background())
	assert.Contains(t, r.out.String(), "Part of the new connection may remain in the vault. Remove it with: keylatch connection remove github-app")
}

func TestSetupGitHubAnotherProcessConnectionIsReportedAndKept(t *testing.T) {
	r := newGitHubRig(t)
	meta := "default/code-hosting/github-app/meta"
	r.g.store = &failingVault{memVault: r.vault, failOn: "config/app_id", intruder: meta}
	_ = r.g.run(context.Background())
	assert.Contains(t, r.vault.m, meta)
	assert.Contains(t, r.out.String(), "Another connection to GitHub appeared")
}

func TestSetupGitHubApprovalShowsBothNamesAndCapsLengths(t *testing.T) {
	r := newGitHubRig(t)
	r.fake.ConvertName = strings.Repeat("N", 100)
	require.NoError(t, r.g.run(context.Background()))
	a := r.asked[0]
	assert.Contains(t, a, "Keylatch asked for")
	assert.NotContains(t, a, strings.Repeat("N", 70))
	assert.Contains(t, a, strings.Repeat("N", 60)+"...")
}

func TestSetupGitHubReplaceNeedsApprovalAndKeepsTheOldOneUntilThen(t *testing.T) {
	r := newGitHubRig(t)
	require.NoError(t, r.g.run(context.Background()))
	old := string(r.vault.m["default/code-hosting/github-app/private_key"])
	r.g.replace, r.g.replaced, r.g.hadOld = true, false, false
	r.fake.Installs = nil
	r.g.approve = func(context.Context, string) error { return errors.New("no") }
	_ = r.g.run(context.Background())
	assert.Equal(t, old, string(r.vault.m["default/code-hosting/github-app/private_key"]))
	assert.Contains(t, r.out.String(), "Next: keylatch setup github")
}

func TestSetupGitHubReplaceStoresTheNewConnection(t *testing.T) {
	r := newGitHubRig(t)
	require.NoError(t, r.g.run(context.Background()))
	r.fake.Installs = nil
	r.out.Reset()
	r.asked = nil
	r.g.replace, r.g.replaced, r.g.hadOld = true, false, false
	r.fake.Installs = nil
	require.NoError(t, r.g.run(context.Background()))
	require.Len(t, r.asked, 1)
	assert.True(t, strings.HasPrefix(r.asked[0], "Replace the stored GitHub connection. "))
	assert.Contains(t, r.out.String(), "Connected as octo, 2 repositories")
	assert.Contains(t, r.vault.m, "default/code-hosting/github-app/meta")
}

func TestSetupGitHubOrgWithAStoredConnectionStops(t *testing.T) {
	r := newGitHubRig(t)
	require.NoError(t, r.g.run(context.Background()))
	posts := countRequests(r.fake, "POST /settings/apps/new")
	r.out.Reset()
	r.g.cfg.Org = "acme"
	err := r.g.run(context.Background())
	assert.Equal(t, exitcode.UserError, githubExit(err))
	assert.Equal(t, "  !!  GitHub is already connected as octo, so --org acme was not used.\nNext: keylatch setup github --org acme --replace\n", r.out.String())
	assert.Equal(t, posts, countRequests(r.fake, "POST /settings/apps/new"))
}

func TestSetupGitHubHasNoBrowserOverSSH(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "10.0.0.1 22 10.0.0.2 22")
	assert.False(t, githubBrowserAvailable())
}

func replaceRig(t *testing.T) (*githubRig, map[string]string) {
	t.Helper()
	r := newGitHubRig(t)
	require.NoError(t, r.g.run(context.Background()))
	// Make the stored connection recognisable.
	r.vault.m["default/code-hosting/github-app/private_key"] = []byte("OLD-KEY")
	before := map[string]string{}
	for k, v := range r.vault.m {
		before[k] = string(v)
	}
	r.out.Reset()
	r.g.replace, r.g.replaced, r.g.hadOld = true, false, false
	r.fake.Installs = nil
	return r, before
}

func vaultCopy(v *memVault) map[string]string {
	out := map[string]string{}
	for k, b := range v.m {
		out[k] = string(b)
	}
	return out
}

func TestSetupGitHubReplaceFailureRestoresTheOldConnection(t *testing.T) {
	for _, failOn := range []string{"private_key", "config/app_id", "config/installation_octo", "/meta"} {
		t.Run(failOn, func(t *testing.T) {
			r, before := replaceRig(t)
			r.g.store = &failingVault{memVault: r.vault, failOn: failOn, times: 1}
			err := r.g.run(context.Background())
			assert.Equal(t, exitcode.OperationFailed, githubExit(err))
			assert.Equal(t, before, vaultCopy(r.vault))
			assert.Contains(t, r.out.String(), "The new connection was not saved. The old one is back as it was.")
			assert.NotContains(t, r.out.String(), "OLD-KEY")
		})
	}
}

func TestSetupGitHubReplaceSaysWhenTheOldOneCannotBePutBack(t *testing.T) {
	r, _ := replaceRig(t)
	r.g.store = &failingVault{memVault: r.vault, failOn: "private_key"}
	_ = r.g.run(context.Background())
	assert.Contains(t, r.out.String(), "the old one could not be put back completely")
}

func TestSetupGitHubReplaceFailedDeleteRestores(t *testing.T) {
	r, before := replaceRig(t)
	r.g.store = &failingVault{memVault: r.vault, deleteFail: true}
	_ = r.g.run(context.Background())
	assert.Equal(t, before, vaultCopy(r.vault))
}

func TestSetupGitHubPartialPointsAtTheOrganizationPage(t *testing.T) {
	r := newGitHubRig(t)
	r.fake.OwnerLogin, r.fake.OwnerType = "acme", "Organization"
	r.fake.OnInstalled = func() {
		r.fake.AddInstall(githubapptest.Install{ID: 7, Login: "acme", Repos: []string{"acme/a", "acme/b"}})
	}
	r.fake.Bad["acme/b"] = true
	r.g.cfg.Org = "acme"
	_ = r.g.run(context.Background())
	assert.Contains(t, r.out.String(), r.fake.URL+"/organizations/acme/settings/installations, then run this again.\nNext: keylatch setup github\n")
}
