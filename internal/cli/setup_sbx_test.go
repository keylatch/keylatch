package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/githubapp"
	"github.com/keylatch/keylatch/internal/githubapp/githubapptest"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/sbxhelper"
	"github.com/keylatch/keylatch/internal/testutil"
)

// The test binary doubles as the keylatch program the helper script runs, so
// the whole chain from the fake sandbox tool to the gateway is real.
const sbxChildListen = "CB_SBX_CHILD_LISTEN"

func init() {
	listen := os.Getenv(sbxChildListen)
	if listen == "" || len(os.Args) != 3 || os.Args[1] != "sbx-credential" {
		return
	}
	sbxGatewayListen = func() string { return listen }
	os.Exit(runSBXCredential(context.Background(), llmcontext.DefaultLookup, os.Args[2], os.Stdout, os.Stderr))
}

const fakeSBX = `#!/bin/sh
d="$FAKE_SBX_DIR"
echo "$@" >> "$d/calls"
case "$1" in
ls) cat "$d/names" ;;
secret)
  case "$2" in
  ls) [ -f "$d/registered" ] && echo "github  my-sandbox" ;;
  set)
    cmd=""
    while [ $# -gt 0 ]; do [ "$1" = "--command" ] && cmd="$2"; shift; done
    [ -f "$d/set-fails" ] && exit 1
    out=$(sh -c "$cmd") || exit 1
    [ -n "$out" ] || exit 1
    printf %s "$out" > "$d/applied"
    : > "$d/registered"
    ;;
  esac ;;
exec)
  [ -f "$d/no-curl" ] && exit 127
  if [ -f "$d/no-reach" ] || [ ! -s "$d/applied" ]; then printf 401; else printf 200; fi
  ;;
esac
`

type sbxRig struct {
	cfgDir string
	fake   *githubapptest.Fake
	vault  *memVault
	addr   string
	state  string
	out    *bytes.Buffer
	s      *sbxSetup
	asked  []string
	policy *config.GitHubAppMintPolicy
	key    []byte
	// method is how the person approves; platform is whether a platform
	// confirmation exists on this computer.
	method   string
	platform bool
	allowed  []string
}

// newSBXRig wires the real gateway and token store on loopback to a fake
// GitHub, a fake sbx command and a temporary home.
func newSBXRig(t *testing.T) *sbxRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("setup sbx is refused on Windows; see TestSetupSBXIsRefusedOnWindowsBeforeAnythingIsDone")
	}
	cfgDir := cbGatewayInit(t)
	isolateOperator(t)
	withInteractiveStdin(t, true)
	require.NoError(t, registry.InitFromConfig(context.Background(), llmcontext.DefaultLookup))

	f := githubapptest.New(t)
	f.OnInstalled = func() {
		f.AddInstall(githubapptest.Install{ID: 7, Login: "octo", Repos: []string{"octo/app", "octo/tools"}})
	}
	r := &sbxRig{cfgDir: cfgDir, fake: f, vault: &memVault{m: map[string][]byte{}}, out: &bytes.Buffer{}, method: "tty+polkit", platform: true}
	r.policy = &config.GitHubAppMintPolicy{AllowRepos: []string{"octo/app", "octo/tools"}}

	gh := &githubSetup{
		out:     r.out,
		store:   r.vault,
		cfg:     githubapp.Config{WebBase: f.URL, APIBase: f.URL, PollEvery: 10 * time.Millisecond, Timeout: 5 * time.Second},
		approve: func(context.Context, string) error { return nil },
		open:    func(u string) (func(), error) { return func() {}, f.Open(u) },
	}
	lookup := llmcontext.DefaultLookup
	r.s = &sbxSetup{
		out:    r.out,
		name:   "my-sandbox",
		dir:    sbxhelper.Dir(cfgDir, "my-sandbox"),
		github: gh,
		sbx:    runSBX,
		approve: func(_ context.Context, summary string) (string, error) {
			r.asked = append(r.asked, summary)
			return r.method, nil
		},
		policy:   func() *config.GitHubAppMintPolicy { return r.policy },
		platform: func() bool { return r.platform },
		allow: func(_ context.Context, repo string) error {
			r.allowed = append(r.allowed, repo)
			if r.policy == nil {
				r.policy = &config.GitHubAppMintPolicy{}
			}
			if !slices.Contains(r.policy.AllowRepos, repo) {
				r.policy.AllowRepos = append(r.policy.AllowRepos, repo)
			}
			return nil
		},
		issue: func(_ context.Context, repo, approval string) (string, string, error) {
			return issueSBXToken(lookup, "my-sandbox", repo, approval)
		},
		revoke: func(_ context.Context, keep string) error { return revokeSBXTokens(lookup, "my-sandbox", keep) },
	}
	exe, err := os.Executable()
	require.NoError(t, err)
	r.s.binary = exe
	r.answer("1\n")

	r.state = t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(r.state, "names"), []byte("other\nmy-sandbox\n"), 0o600))
	bin := filepath.Join(t.TempDir(), "sbx")
	require.NoError(t, os.WriteFile(bin, []byte(fakeSBX), 0o700))
	prev := sbxBinary
	sbxBinary = bin
	t.Cleanup(func() { sbxBinary = prev })
	t.Setenv("FAKE_SBX_DIR", r.state)

	r.key, err = LoadGatewaySigningKey(lookup, false)
	require.NoError(t, err)
	r.startGateway(t)
	return r
}

func (r *sbxRig) answer(in string) { r.s.in = bufio.NewReader(strings.NewReader(in)) }

// connectGitHub runs `setup github` first, off screen.
func (r *sbxRig) connectGitHub(t *testing.T) {
	t.Helper()
	r.s.github.out = &bytes.Buffer{}
	require.NoError(t, r.s.github.run(context.Background()))
	r.s.github.out = r.out
}

func (r *sbxRig) startGateway(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	r.addr = ln.Addr().String()
	r.s.listen = func() string { return r.addr }
	sbxGatewayListenSet(t, r.addr)
	t.Setenv(sbxChildListen, r.addr)

	auditDir := filepath.Join(t.TempDir(), "audit")
	require.NoError(t, os.Mkdir(auditDir, 0o700))
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	lg, err := audit.Open(filepath.Join(auditDir, "audit.log"), salt, make([]byte, 32))
	require.NoError(t, err)
	t.Cleanup(func() { _ = lg.Close() })

	opts := gateway.ServerOptions{
		Listener:       ln,
		Bind:           r.addr,
		SigningKey:     append([]byte(nil), r.key...),
		TokenStorePath: paths.GatewayTokens(llmcontext.DefaultLookup),
		ApprovalsDir:   filepath.Join(t.TempDir(), "approvals"),
		AuditLogger:    lg,
		Vault:          r.vault,
		GitHubMint: &gateway.GitHubMintOptions{
			Connection: githubConnection, Namespace: githubNamespace, Category: "code-hosting",
			Policy: r.policy, APIBase: r.fake.URL,
		},
	}
	opts.Env = llmcontext.DefaultLookup
	srv, err := gateway.New(opts)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func (r *sbxRig) calls(t *testing.T) []string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(r.state, "calls"))
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func (r *sbxRig) activeTokens(t *testing.T) []token.Token {
	t.Helper()
	toks, err := token.List(token.ListOpts{}, paths.GatewayTokens(llmcontext.DefaultLookup))
	require.NoError(t, err)
	return toks
}

const sbxSuccessScreen = `
  ok  Found the sandbox "my-sandbox"
  ok  GitHub is connected

1 of 2  Which repository may it use?
  1) octo/app
  2) octo/tools
Choose:
2 of 2  Keylatch will give Docker Sandboxes a GitHub pass for octo/app only.
Each pass lasts one hour. The agent in the sandbox does not see it.
Keylatch cannot check each request the sandbox makes with it.

  ok  The sandbox can reach octo/app

Finished.
`

func TestSetupSBXGivesOneRepositoryAndProvesIt(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	require.NoError(t, r.s.run(context.Background()))
	assert.Equal(t, sbxSuccessScreen, strings.Replace(r.out.String(), "Choose: \n", "Choose:\n", 1), "the prompt ends in a space the screen text cannot show")

	// One approval, naming the repository and the limit.
	require.Len(t, r.asked, 1)
	assert.Contains(t, r.asked[0], "my-sandbox")
	assert.Contains(t, r.asked[0], "octo/app only")
	assert.Contains(t, r.asked[0], "cannot check or record each request")
	assert.Contains(t, r.asked[0], "read and change code and pull requests in that repository")
	assert.Contains(t, r.asked[0], "up to 30 days while it is used")

	// The helper was registered as an absolute path, with the refresh.
	helper := filepath.Join(r.s.dir, sbxhelper.HelperFile)
	assert.Contains(t, r.calls(t), "secret set github --sandbox my-sandbox --command "+helper+" --refresh 55m --no-input")

	// What the sandbox tool received is the GitHub token, got through the helper and the gateway.
	applied, err := os.ReadFile(filepath.Join(r.state, "applied"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(applied), "ghs_"), "a GitHub installation token")

	// The gateway token is limited to the repository and nothing else.
	toks := r.activeTokens(t)
	require.Len(t, toks, 1)
	assert.Equal(t, "sbx-my-sandbox", toks[0].Actor)
	assert.Equal(t, []string{"octo/app"}, toks[0].Repositories)
	assert.Equal(t, []string{token.MintRepositoryCapability}, toks[0].Capabilities)
	assert.Equal(t, "human", string(toks[0].CallerKind))
	assert.Equal(t, "tty+polkit", toks[0].Approval)
	assert.Contains(t, r.calls(t), "exec my-sandbox -- curl -sS -o /dev/null -w %{http_code} https://github.com/octo/app.git/info/refs?service=git-receive-pack")
	assert.NotNil(t, toks[0].RenewUntil)
	assert.LessOrEqual(t, time.Until(toks[0].ExpiresAt), time.Hour)

	// The script holds no secret; the private folder does.
	script, _ := os.ReadFile(helper)
	assert.NotContains(t, string(script), "eyJ")
	st, err := os.Stat(r.s.dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), st.Mode().Perm())

	// Neither token reaches the screen.
	assert.NotContains(t, r.out.String(), string(applied))
	grant, err := sbxhelper.Read(r.s.dir, "my-sandbox")
	require.NoError(t, err)
	assert.NotContains(t, r.out.String(), grant.Token)
}

func TestSetupSBXRunAgainAsksNothingAndMakesNoNewToken(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	require.NoError(t, r.s.run(context.Background()))
	before := r.activeTokens(t)

	r.out.Reset()
	r.answer("")
	require.NoError(t, r.s.run(context.Background()))
	assert.Equal(t, "\n  ok  Found the sandbox \"my-sandbox\"\n  ok  GitHub is connected\n  ok  The sandbox can reach octo/app\n\nFinished.\n", r.out.String())
	assert.Len(t, r.asked, 1)
	after := r.activeTokens(t)
	require.Len(t, after, 1)
	assert.Equal(t, before[0].ID, after[0].ID)
}

func TestSetupSBXAnExpiredPassIsReplacedAndTheOldOneEnded(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	require.NoError(t, r.s.run(context.Background()))
	old := r.activeTokens(t)[0]

	// The gateway token ended, as it does after an hour without use.
	require.NoError(t, token.Revoke(old.ID, paths.GatewayTokens(llmcontext.DefaultLookup), r.key))

	r.out.Reset()
	r.answer("2\n")
	require.NoError(t, r.s.run(context.Background()))
	assert.Contains(t, r.out.String(), "The sandbox can reach octo/tools")
	toks := r.activeTokens(t)
	require.Len(t, toks, 1)
	assert.NotEqual(t, old.ID, toks[0].ID)
	assert.Equal(t, []string{"octo/tools"}, toks[0].Repositories)
	assert.Len(t, r.asked, 2)
}

func TestSetupSBXConnectsGitHubWhenItIsNot(t *testing.T) {
	r := newSBXRig(t)
	prev := githubBrowserAvailable
	githubBrowserAvailable = func() bool { return true }
	t.Cleanup(func() { githubBrowserAvailable = prev })

	require.NoError(t, r.s.run(context.Background()))
	assert.Contains(t, r.out.String(), "Waiting for GitHub...")
	assert.Contains(t, r.out.String(), "ok  GitHub is connected")
	assert.Contains(t, r.out.String(), "Finished.")
}

func TestSetupSBXWithoutABrowserSaysSo(t *testing.T) {
	r := newSBXRig(t)
	prev := githubBrowserAvailable
	githubBrowserAvailable = func() bool { return false }
	t.Cleanup(func() { githubBrowserAvailable = prev })

	err := r.s.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Contains(t, r.out.String(), "Run this on a computer with a web browser.")
	assert.Contains(t, r.out.String(), "!!  GitHub is not connected.\nNext: keylatch setup github\n")
	assert.Empty(t, r.activeTokens(t))
}

func TestSetupSBXFailuresSayOneThingToDo(t *testing.T) {
	cases := []struct {
		name    string
		arrange func(*testing.T, *sbxRig)
		want    string
	}{
		{"no such sandbox", func(t *testing.T, r *sbxRig) {
			require.NoError(t, os.WriteFile(filepath.Join(r.state, "names"), []byte("other\n"), 0o600))
		}, "!!  There is no sandbox with that name.\nNext: keylatch setup sbx my-sandbox\n"},
		{"sbx not installed", func(*testing.T, *sbxRig) { sbxBinary = "/nonexistent/sbx" },
			"!!  Docker Sandboxes (the sbx command) was not found on this computer. Install it, then run this again.\nNext: keylatch setup sbx my-sandbox\n"},
		{"gateway not running", func(_ *testing.T, r *sbxRig) { r.s.listen = func() string { return "127.0.0.1:1" } },
			"!!  The gateway is not running.\nNext: keylatch gateway up\n"},
		{"gateway not on loopback", func(_ *testing.T, r *sbxRig) { r.s.listen = func() string { return "10.0.2.2:7878" } },
			"!!  The gateway is not running.\nNext: keylatch gateway up\n"},
		{"approval declined", func(_ *testing.T, r *sbxRig) {
			r.s.approve = func(context.Context, string) (string, error) { return "", NewSecurityBlock("no") }
		}, "!!  The GitHub pass was not given because it was not approved.\nNext: keylatch setup sbx my-sandbox\n"},
		{"no repository chosen", func(_ *testing.T, r *sbxRig) { r.answer(strings.Repeat("7\n", 12)) },
			"!!  No repository was chosen.\nNext: keylatch setup sbx my-sandbox\n"},
		{"no answer", func(_ *testing.T, r *sbxRig) { r.answer("") },
			"!!  Setup needs an answer and there is no terminal to ask."},
		{"sbx refuses the secret", func(t *testing.T, r *sbxRig) {
			require.NoError(t, os.WriteFile(filepath.Join(r.state, "set-fails"), nil, 0o600))
		}, "!!  The GitHub pass could not be put in place, so it was removed.\nNext: keylatch setup sbx my-sandbox\n"},
		{"the change to the gateway policy is declined", func(_ *testing.T, r *sbxRig) {
			r.policy.AllowRepos = []string{"octo/tools"}
			r.s.allow = func(context.Context, string) error { return onboarding.ErrSbxNotApproved }
		}, "!!  The GitHub pass was not given because it was not approved.\nNext: keylatch setup sbx my-sandbox\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newSBXRig(t)
			r.connectGitHub(t)
			c.arrange(t, r)
			err := r.s.run(context.Background())
			assert.Equal(t, exitcode.OperationFailed, githubExit(err))
			assert.Contains(t, r.out.String(), c.want)
			assert.NotContains(t, r.out.String(), "Finished.")
			assert.NotContains(t, r.out.String(), "Saved, not tested yet.")
			// A failed setup leaves no pass behind.
			assert.Empty(t, r.activeTokens(t))
			assert.NoDirExists(t, r.s.dir)
		})
	}
}

func TestSetupSBXAProofThatFailsIsSavedNotFinished(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	require.NoError(t, os.WriteFile(filepath.Join(r.state, "no-reach"), nil, 0o600))

	err := r.s.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Contains(t, r.out.String(), "Saved, not tested yet.\n  !!  The sandbox could not reach the repository with the pass.\nNext: keylatch setup sbx my-sandbox\n")
	assert.NotContains(t, r.out.String(), "Finished.")
	assert.Len(t, r.activeTokens(t), 1, "the pass stays, so the next run only tests again")
}

func TestSetupSBXAnotherRepositoryCannotBeUsedFromTheGrant(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	require.NoError(t, r.s.run(context.Background()))

	// The folder is edited to name a repository the policy allows.
	g, err := sbxhelper.Read(r.s.dir, "my-sandbox")
	require.NoError(t, err)
	g.Repository = "octo/tools"
	_, err = sbxhelper.Write(r.s.dir, g, r.s.binary)
	require.NoError(t, err)

	var out, errOut bytes.Buffer
	code := runSBXCredential(context.Background(), llmcontext.DefaultLookup, r.s.dir, &out, &errOut)
	assert.Equal(t, exitcode.OperationFailed, code)
	assert.Empty(t, out.String())
	assert.Contains(t, errOut.String(), "Run: keylatch gateway status")
}

func TestSBXCredentialPrintsOnlyTheTokenAndNothingOnFailure(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	require.NoError(t, r.s.run(context.Background()))

	var out, errOut bytes.Buffer
	require.Equal(t, 0, runSBXCredential(context.Background(), llmcontext.DefaultLookup, r.s.dir, &out, &errOut))
	assert.True(t, strings.HasPrefix(out.String(), "ghs_"))
	assert.NotContains(t, out.String(), "\n")
	assert.Empty(t, errOut.String())

	// The gateway is down: nothing on stdout, the reason on stderr.
	out.Reset()
	sbxGatewayListenSet(t, "127.0.0.1:1")
	code := runSBXCredential(context.Background(), llmcontext.DefaultLookup, r.s.dir, &out, &errOut)
	assert.Equal(t, exitcode.OperationFailed, code)
	assert.Empty(t, out.String())
	assert.Equal(t, "keylatch: The Keylatch gateway is not running. Run: keylatch gateway up\n", errOut.String())
}

func TestSBXCredentialAfterAnHourWithoutUseSaysWhatToRun(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	require.NoError(t, r.s.run(context.Background()))
	old := r.activeTokens(t)[0]
	require.NoError(t, token.Revoke(old.ID, paths.GatewayTokens(llmcontext.DefaultLookup), r.key))

	var out, errOut bytes.Buffer
	code := runSBXCredential(context.Background(), llmcontext.DefaultLookup, r.s.dir, &out, &errOut)
	assert.Equal(t, exitcode.OperationFailed, code)
	assert.Empty(t, out.String())
	assert.Contains(t, errOut.String(), "it lasts one hour without use. Run: keylatch setup sbx my-sandbox")
	assert.NotContains(t, errOut.String(), "eyJ")
}

func TestSBXCredentialRefusesAnAgentSession(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	require.NoError(t, r.s.run(context.Background()))
	before := len(r.fake.Requests)

	var out, errOut bytes.Buffer
	agent := func(k string) string {
		if k == "CLAUDECODE" {
			return "1"
		}
		return ""
	}
	code := runSBXCredential(context.Background(), agent, r.s.dir, &out, &errOut)
	assert.Equal(t, exitcode.SecurityBlock, code)
	assert.Empty(t, out.String())
	assert.Contains(t, errOut.String(), "never given to an AI agent session")
	assert.Len(t, r.fake.Requests, before, "GitHub was not asked")
}

func TestSBXCredentialRejectsAFolderThatIsNotASandbox(t *testing.T) {
	testutil.ClearLLMSessionEnv(t)
	var out, errOut bytes.Buffer
	for _, dir := range []string{"relative", "/tmp/a b", "/tmp/.."} {
		errOut.Reset()
		assert.Equal(t, exitcode.UserError, runSBXCredential(context.Background(), llmcontext.DefaultLookup, dir, &out, &errOut), dir)
	}
	assert.Empty(t, out.String())
}

func TestSetupSBXRefusesAnAgentSessionBeforeAnything(t *testing.T) {
	r := newSBXRig(t)
	t.Setenv("CLAUDECODE", "1")
	presencetest.Approve(t)
	_, err := runCLI(t, "setup", "sbx", "my-sandbox")
	assert.Equal(t, exitcode.SecurityBlock, githubExit(err))
	assert.NoFileExists(t, filepath.Join(r.state, "calls"), "sbx was not run")
	assert.Empty(t, r.activeTokens(t))
}

func TestSetupSBXNeedsATerminalAndAValidName(t *testing.T) {
	newSBXRig(t)
	withInteractiveStdin(t, false)
	_, err := runCLI(t, "setup", "sbx", "my-sandbox")
	assertSecurityBlock(t, err)

	withInteractiveStdin(t, true)
	_, err = runCLI(t, "setup", "sbx", "../x")
	require.Error(t, err)
	_, err = runCLI(t, "setup", "sbx")
	require.Error(t, err)
}

func TestSetupSBXScreenReadsALineAndNeverASecret(t *testing.T) {
	s := &sbxScreen{out: &bytes.Buffer{}, in: bufio.NewReader(strings.NewReader("x\n"))}
	_, err := s.Secret(context.Background(), "?")
	assert.ErrorIs(t, err, onboarding.ErrInputRequired)
	got, err := s.Ask(context.Background(), "Choose: ", nil)
	assert.NoError(t, err)
	assert.Equal(t, "x", got)
}

func TestSBXCredentialIsHiddenAndTakesOneFolder(t *testing.T) {
	cmd := newSBXCredentialCmd()
	assert.True(t, cmd.Hidden)
	assert.Error(t, cmd.Args(cmd, nil))
	assert.NoError(t, cmd.Args(cmd, []string{"/x"}))
}

// sbxGatewayListenSet points the helper at an address for one test.
func sbxGatewayListenSet(t *testing.T, addr string) {
	t.Helper()
	prev := sbxGatewayListen
	sbxGatewayListen = func() string { return addr }
	t.Cleanup(func() { sbxGatewayListen = prev })
}

const needsHuman = "!!  The gateway's mint_policy does not accept a pass approved at a terminal alone: add \"human\" to its callers, then run this again.\n"

// Who may mint is checked before the person is asked anything, and again with
// the way they approved.
func TestSetupSBXSaysWhatToChangeBeforeAskingForApproval(t *testing.T) {
	cases := map[string]func(*sbxRig){
		"no platform confirmation and the default callers": func(r *sbxRig) { r.platform = false },
		"the defaults spelled out":                         func(r *sbxRig) { r.policy.Callers = []string{"service", "host"} },
		"callers without human":                            func(r *sbxRig) { r.policy.Callers = []string{"service"} },
		"no policy and no platform confirmation":           func(r *sbxRig) { r.policy, r.platform = nil, false },
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			r := newSBXRig(t)
			r.connectGitHub(t)
			arrange(r)
			err := r.s.run(context.Background())
			assert.Equal(t, exitcode.OperationFailed, githubExit(err))
			assert.Contains(t, r.out.String(), needsHuman)
			assert.Contains(t, r.out.String(), "Next: keylatch gateway status\n")
			assert.Contains(t, r.out.String(), "gateway apply -f gateway.json", "the exact change is shown")
			assert.Contains(t, r.out.String(), `.mint_policy.callers to ["service", "host", "human"]`)
			assert.NotContains(t, r.out.String(), "1 of 2", "nothing was asked")
			assert.Empty(t, r.asked)
			assert.Empty(t, r.activeTokens(t))
		})
	}
}

func TestSetupSBXRefusesATerminalOnlyApprovalAfterwards(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	r.method = "tty" // the platform confirmation was unavailable when asked
	err := r.s.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Contains(t, r.out.String(), needsHuman)
	assert.Len(t, r.asked, 1)
	assert.Empty(t, r.activeTokens(t), "no token was made")
}

func TestSetupSBXAcceptsATerminalApprovalWhenThePolicyNamesHumans(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	r.platform, r.method = false, "tty"
	r.policy.Callers = []string{"service", "human"}
	require.NoError(t, r.s.run(context.Background()))
	assert.Equal(t, "tty", r.activeTokens(t)[0].Approval)
}

func TestSetupSBXProofNeedsTheCredentialEvenForAPublicRepository(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	require.NoError(t, r.s.run(context.Background()))
	// Without the pass in the request GitHub answers 401 for the push advertisement.
	require.NoError(t, os.Remove(filepath.Join(r.state, "applied")))
	r.out.Reset()
	r.answer("")
	err := r.s.run(context.Background())
	assert.NotNil(t, err)
	assert.NotContains(t, r.out.String(), "Finished.")
}

func TestSetupSBXAddsTheRepositoryToTheGatewayPolicyOnItsOwn(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	r.policy.AllowRepos = []string{"octo/tools"}
	require.NoError(t, r.s.run(context.Background()))
	assert.Equal(t, []string{"octo/app"}, r.allowed)
	assert.Contains(t, r.out.String(), "Finished.")
}

func TestSetupSBXSaysWhyThePolicyStillRefuses(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	r.policy.DenyOwners = []string{"octo"}
	err := r.s.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Contains(t, r.out.String(), `Why: mint denied by policy: owner "octo" is on the deny list`)
	assert.Contains(t, r.out.String(), "Next: keylatch gateway status\n")
	assert.Empty(t, r.asked)
	assert.Empty(t, r.activeTokens(t))
}

func TestSetupSBXRepositoryQuestionAsksAgainAndNarrowsALongList(t *testing.T) {
	var many []string
	for i := range 25 {
		many = append(many, fmt.Sprintf("octo/service-%02d", i))
	}
	many = append(many, "octo/website")
	out := &bytes.Buffer{}
	s := &sbxSetup{out: out}
	screen := func(in string) onboarding.Asker {
		return &sbxScreen{out: out, in: bufio.NewReader(strings.NewReader(in))}
	}

	// Too many to print: nothing is listed until the person types part of a name.
	got, err := s.chooseRepository(context.Background(), screen("zzz\nsite\n1\n"), many)
	require.NoError(t, err)
	assert.Equal(t, "octo/website", got)
	assert.Contains(t, out.String(), "26 repositories. Type part of the name: ")
	assert.Contains(t, out.String(), `No repository matches "zzz".`)
	assert.NotContains(t, out.String(), "service-03")

	// A long match list asks for more of the name; an exact name is taken at once.
	out.Reset()
	got, err = s.chooseRepository(context.Background(), screen("serv\nOCTO/service-07\n"), many)
	require.NoError(t, err)
	assert.Equal(t, "octo/service-07", got)
	assert.Contains(t, out.String(), "25 repositories match. Type more of the name.")

	// A wrong number on a short list asks again; the end of input ends the question.
	out.Reset()
	got, err = s.chooseRepository(context.Background(), screen("9\n2\n"), []string{"octo/a", "octo/b"})
	require.NoError(t, err)
	assert.Equal(t, "octo/b", got)
	_, err = s.chooseRepository(context.Background(), screen(""), many)
	assert.ErrorIs(t, err, onboarding.ErrInputRequired)
}

func TestSetupSBXSaysSoWhenTheSandboxHasNoCurl(t *testing.T) {
	r := newSBXRig(t)
	r.connectGitHub(t)
	require.NoError(t, os.WriteFile(filepath.Join(r.state, "no-curl"), nil, 0o600))
	err := r.s.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Contains(t, r.out.String(), "Saved, not tested yet.\n  !!  The sandbox has no curl command, so the pass could not be tested. Install curl in the sandbox, then run this again.")
}

func TestSetupSBXIsRefusedOnWindowsBeforeAnythingIsDone(t *testing.T) {
	prev := sbxHostOS
	sbxHostOS = "windows"
	t.Cleanup(func() { sbxHostOS = prev })
	dir := filepath.Join(t.TempDir(), "sandbox")
	var out bytes.Buffer
	s := &sbxSetup{
		out: &out, name: "my-sandbox", dir: dir,
		github: &githubSetup{out: &out},
		sbx: func(context.Context, time.Duration, ...string) (string, error) {
			t.Fatal("sbx was run")
			return "", nil
		},
		approve: func(context.Context, string) (string, error) { t.Fatal("the person was asked"); return "", nil },
		issue: func(context.Context, string, string) (string, string, error) {
			t.Fatal("a token was made")
			return "", "", nil
		},
	}
	err := s.run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Equal(t, "  !!  "+onboarding.ErrSbxUnsupported.Message+"\nNext: keylatch setup\n", out.String())
	assert.NoDirExists(t, dir)
}

func TestSetupSBXWindowsMessageDoesNotPointToDoctor(t *testing.T) {
	assert.Equal(t, "keylatch setup", onboarding.ErrSbxUnsupported.Next)
	assert.NotContains(t, onboarding.ErrSbxUnsupported.Message, "yet.\n")
}

// isolateOperator points the operator's home, which keylatch reads from the
// user database and not from $HOME, at a temporary directory, and makes any
// systemctl call fail the test, so no test touches the real configuration or
// service.
func isolateOperator(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	prev := operatorHome
	operatorHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { operatorHome = prev })
	prevCtl := systemctlRunFunc
	systemctlRunFunc = func(args ...string) ([]byte, error) {
		t.Errorf("systemctl %v was called", args)
		return nil, errors.New("no systemctl in tests")
	}
	t.Cleanup(func() { systemctlRunFunc = prevCtl })
}

// The change setup makes to the gateway's policy is the one `gateway apply`
// would show and ask about, and nothing is written without the approval.
func seedGatewayPolicy(t *testing.T, withMint bool) {
	t.Helper()
	cbIsolate(t)
	isolateOperator(t)
	withInteractiveStdin(t, true)
	cfg, path, err := operatorConfigForEdit()
	require.NoError(t, err)
	cfg.Connections = map[string]config.ConnectionPolicy{githubConnection: {Mint: &config.MintPolicy{GitHubApp: &config.GitHubAppMintPolicy{AllowRepos: []string{"octo/tools"}}}}}
	if withMint {
		require.NoError(t, storeGatewaySettings(&cfg, gatewaySettings{GitHubMint: githubConnection}))
	}
	require.NoError(t, config.Save(path, cfg))
}

func TestAllowRepoInPolicyShowsTheChangeAndAsksFirst(t *testing.T) {
	seedGatewayPolicy(t, true)
	seen := presencetest.Record(t)
	var out bytes.Buffer
	require.NoError(t, allowRepoInPolicy(context.Background(), &out, "octo/app"))

	cfg, err := operatorConfig()
	require.NoError(t, err)
	assert.Equal(t, []string{"octo/tools", "octo/app"}, githubAppMintPolicy(cfg, githubConnection).AllowRepos)
	assert.Contains(t, out.String(), "The gateway does not allow octo/app yet. Keylatch will change it:")
	require.Len(t, *seen, 1)
	assert.Contains(t, (*seen)[0], "gateway.apply")
	assert.Contains(t, (*seen)[0], "octo/app")

	// Already allowed: no change and no question.
	out.Reset()
	require.NoError(t, allowRepoInPolicy(context.Background(), &out, "octo/app"))
	assert.Empty(t, out.String())
	assert.Len(t, *seen, 1)
}

func TestAllowRepoInPolicyTurnsOnTheMintConnectionAndCreatesThePolicy(t *testing.T) {
	cbIsolate(t)
	isolateOperator(t)
	withInteractiveStdin(t, true)
	presencetest.Approve(t)
	require.NoError(t, allowRepoInPolicy(context.Background(), io.Discard, "octo/app"))
	cfg, err := operatorConfig()
	require.NoError(t, err)
	assert.Equal(t, githubConnection, settingsFromConfig(cfg).GitHubMint)
	p := githubAppMintPolicy(cfg, githubConnection)
	require.NotNil(t, p)
	assert.Equal(t, []string{"octo/app"}, p.AllowRepos)
	assert.Empty(t, p.Callers, "the default callers stay")
}

func TestAllowRepoInPolicyChangesNothingWithoutApproval(t *testing.T) {
	seedGatewayPolicy(t, true)
	presencetest.Decline(t)
	err := allowRepoInPolicy(context.Background(), io.Discard, "octo/app")
	assert.ErrorIs(t, err, onboarding.ErrSbxNotApproved)
	cfg, _ := operatorConfig()
	assert.Equal(t, []string{"octo/tools"}, githubAppMintPolicy(cfg, githubConnection).AllowRepos)

	t.Setenv("CLAUDECODE", "1")
	presencetest.Approve(t)
	err = allowRepoInPolicy(context.Background(), io.Discard, "octo/app")
	assert.ErrorIs(t, err, onboarding.ErrSbxNotApproved, "an agent session is refused")
	cfg, _ = operatorConfig()
	assert.Equal(t, []string{"octo/tools"}, githubAppMintPolicy(cfg, githubConnection).AllowRepos)
}
