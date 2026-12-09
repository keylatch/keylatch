package cli

import (
	"bytes"
	"context"
	"errors"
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
	require.NoError(t, r.g.run(context.Background()))
	out := r.out.String()
	assert.Contains(t, out, "  !!  octo/broken: GitHub did not give access.\n  ok  Connected as octo, 2 repositories\n")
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
	assert.Contains(t, r.out.String(), "Saved, not tested yet.\n  !!  GitHub gave access to no repository.\nNext: keylatch setup github\n")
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
