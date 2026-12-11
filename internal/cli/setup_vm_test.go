package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
	"github.com/keylatch/keylatch/internal/vmtunnel"
)

// fakeVM stands for the VM. Scripts sent to it run for real, with sh, in a
// temporary home folder, so the files, modes and git settings are the real
// result; only the network between the two computers is faked.
type fakeVM struct {
	t        *testing.T
	home     string
	gitOK    bool
	ghBypass bool
	down     bool
	logins   []string
	argv     [][]string
	jump     string
	hostChk  string

	hostKey    string
	hostFP     string
	user       string
	hostname   string
	evil       string
	reportedFP string
	tunnelUp   bool
	tokenValid func() bool
	certOK     bool
	repoOK     map[string]bool
}

func newFakeVM(t *testing.T) *fakeVM {
	_, pub, err := vmtunnel.NewKey("host")
	require.NoError(t, err)
	f := strings.Fields(pub)
	return &fakeVM{t: t, home: t.TempDir(), gitOK: true, certOK: true, repoOK: map[string]bool{}, tokenValid: func() bool { return true },
		hostKey: f[0] + " " + f[1], hostFP: vmtunnel.Fingerprint(pub)}
}

type vmRunnerFunc func(ctx context.Context, argv []string, stdin io.Reader) (vmtunnel.Result, error)

func (f vmRunnerFunc) Run(ctx context.Context, argv []string, stdin io.Reader) (vmtunnel.Result, error) {
	return f(ctx, argv, stdin)
}

func (f *fakeVM) loginRunner() vmtunnel.Runner {
	return vmRunnerFunc(func(_ context.Context, argv []string, stdin io.Reader) (vmtunnel.Result, error) {
		f.argv = append(f.argv, argv)
		b, _ := io.ReadAll(stdin)
		script := string(b)
		f.logins = append(f.logins, script)
		if f.down {
			return vmtunnel.Result{Exit: 255}, nil
		}
		if strings.HasPrefix(script, "printf 'home=") {
			git := "no"
			if f.gitOK {
				git = "ok"
			}
			out := fmt.Sprintf("home=%s\ngit=%s\nfreeport=41001\nhostkey=%s\ngh=/usr/bin/gh\n", f.home, git, f.hostKey)
			if f.ghBypass {
				out += "ghfirst=no\n"
			}
			return vmtunnel.Result{Stdout: []byte(out), Stderr: f.sshNoise()}, nil
		}
		cmd := exec.Command("sh", "-s")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + f.home, "GIT_CONFIG_NOSYSTEM=1"}
		cmd.Stdin = strings.NewReader(script)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return vmtunnel.Result{Stdout: out.Bytes(), Stderr: append(f.sshNoise(), out.Bytes()...), Exit: ee.ExitCode()}, nil
		}
		return vmtunnel.Result{Stdout: out.Bytes(), Stderr: f.sshNoise()}, err
	})
}

// sshNoise is what a verbose ssh writes to standard error, with the line that
// names the host key it accepted.
func (f *fakeVM) sshNoise() []byte {
	fp := f.hostFP
	if f.reportedFP != "" {
		fp = f.reportedFP
	}
	return []byte("debug1: something\n" + f.evil + "Server host key: ssh-ed25519 " + fp + "\n")
}

func (f *fakeVM) backgroundRunner() vmtunnel.Runner {
	return vmRunnerFunc(func(_ context.Context, argv []string, _ io.Reader) (vmtunnel.Result, error) {
		f.argv = append(f.argv, argv)
		if slices.Contains(argv, "-G") {
			user, host := "me", "devbox"
			if f.user != "" {
				user = f.user
			}
			if f.hostname != "" {
				host = f.hostname
			}
			out := "user " + user + "\nhostname " + host + "\nport 22\n"
			if f.jump != "" {
				out += "proxyjump " + f.jump + "\n"
			}
			if f.hostChk != "" {
				out += "stricthostkeychecking " + f.hostChk + "\n"
			}
			return vmtunnel.Result{Stdout: []byte(out)}, nil
		}
		if f.down {
			return vmtunnel.Result{Exit: 255}, nil
		}
		if _, err := os.Stat(filepath.Join(f.home, ".config/keylatch/vm-check")); err != nil {
			return vmtunnel.Result{Exit: 127}, nil
		}
		ok := func(b bool) string {
			if b {
				return "ok"
			}
			return "no"
		}
		_, terr := os.Stat(filepath.Join(f.home, ".config/keylatch/token"))
		var b strings.Builder
		fmt.Fprintf(&b, "git=%s\nfiles=ok\ntokenfile=%s\nreach=%s\n", ok(f.gitOK), ok(terr == nil), ok(f.tunnelUp))
		fmt.Fprintf(&b, "token=%s\ncert=%s\n", ok(f.tokenValid()), ok(f.certOK))
		script, _ := os.ReadFile(filepath.Join(f.home, ".config/keylatch/vm-check"))
		for _, m := range regexp.MustCompile(`(?m)^check '([^']+)'$`).FindAllStringSubmatch(string(script), -1) {
			okRepo, set := f.repoOK[m[1]]
			fmt.Fprintf(&b, "repo=%s %s\n", m[1], ok(!set || okRepo))
		}
		return vmtunnel.Result{Stdout: []byte(b.String())}, nil
	})
}

type fakeVMGateway struct {
	ready       error
	running     bool
	listenerUp  bool
	applied     []vmtunnel.Guest
	matches     *vmtunnel.Guest
	ca          []byte
	minted      []string
	revoked     []string
	others      []string
	mintErr     error
	mintRepos   [][]string
	mintSummary string
}

func (g *fakeVMGateway) Ready() error           { return g.ready }
func (g *fakeVMGateway) Running() bool          { return g.running }
func (g *fakeVMGateway) ListenerUp(int) bool    { return g.listenerUp }
func (g *fakeVMGateway) FreePort() (int, error) { return 47001, nil }
func (g *fakeVMGateway) CAPEM() ([]byte, error) { return g.ca, nil }
func (g *fakeVMGateway) Revoke(id string) error { g.revoked = append(g.revoked, id); return nil }
func (g *fakeVMGateway) RevokeOthers(_, keep string) error {
	g.others = append(g.others, keep)
	return nil
}

func (g *fakeVMGateway) ListenerMatches(x vmtunnel.Guest) bool {
	return g.matches != nil && g.matches.HostPort == x.HostPort && slices.Equal(g.matches.Repositories, x.Repositories)
}

func (g *fakeVMGateway) Apply(_ context.Context, x vmtunnel.Guest) error {
	g.applied = append(g.applied, x)
	g.matches = &x
	g.listenerUp = true
	return nil
}

func (g *fakeVMGateway) MintToken(_ context.Context, _, summary string, repos []string) (string, string, error) {
	g.mintRepos = append(g.mintRepos, repos)
	g.mintSummary = summary
	if g.mintErr != nil {
		return "", "", g.mintErr
	}
	n := len(g.minted) + 1
	jwt := fmt.Sprintf("eyJ.token-%d.sig", n)
	g.minted = append(g.minted, jwt)
	return jwt, fmt.Sprintf("id-%d", n), nil
}

type fakeManager struct {
	installed []vmtunnel.Service
	vm        *fakeVM
	stopped   bool
	removed   int
}

func (m *fakeManager) Install(s vmtunnel.Service) error {
	m.installed = append(m.installed, s)
	m.vm.tunnelUp = true
	return nil
}

func (m *fakeManager) Remove(string) error {
	m.removed++
	m.installed = nil
	m.vm.tunnelUp = false
	return nil
}

func (m *fakeManager) Active(string) (bool, error) { return len(m.installed) > 0 && !m.stopped, nil }

func vmTestCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

type vmRig struct {
	t       *testing.T
	out     *bytes.Buffer
	vm      *fakeVM
	gw      *fakeVMGateway
	mgr     *fakeManager
	gh      *githubRig
	answers []string
	asked   int
	cfgDir  string
}

func newVMRig(t *testing.T, repos ...string) *vmRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the guest scripts are for Linux and macOS")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	gh := newGitHubRig(t, repos...)
	require.NoError(t, gh.g.run(context.Background()))
	r := &vmRig{t: t, out: &bytes.Buffer{}, vm: newFakeVM(t), gw: &fakeVMGateway{running: true, ca: vmTestCA(t)}, gh: gh, cfgDir: filepath.Join(t.TempDir(), "keylatch")}
	r.mgr = &fakeManager{vm: r.vm}
	gh.g.out = r.out
	return r
}

func (r *vmRig) setup(dest string, doctor bool) *vmSetup {
	d, err := vmtunnel.ParseDest(dest)
	require.NoError(r.t, err)
	r.out.Reset()
	return &vmSetup{
		out: r.out, doctor: doctor, dest: d, name: d.Name(), ssh: "/usr/bin/ssh",
		background: r.vm.backgroundRunner(), login: r.vm.loginRunner(),
		store: vmtunnel.Store{Dir: r.cfgDir}, svc: r.mgr, gw: r.gw, github: r.gh.g,
		readLine: func() string {
			r.asked++
			a := "yes"
			if len(r.answers) > 0 {
				a, r.answers = r.answers[0], r.answers[1:]
			}
			fmt.Fprintln(r.out, a)
			return a
		},
		sleep: func(context.Context, time.Duration) {},
		ports: func(n int) ([]int, error) { return []int{41001, 41002, 41003, 41004, 41005, 41006}[:n], nil },
	}
}

var vmFirstRunScreen = `
  ok  Connected to devbox
  ok  Git is installed there
  ok  GitHub is connected

1 of 2  Which repositories may this VM use?
  1) octo/app
  2) octo/tools
Numbers, or "all": all

2 of 2  Let devbox read and change octo/app and octo/tools for 30 days?
` + vmConsentText("devbox") + `Type "yes" to allow: yes

  ok  devbox can use octo/app
  ok  devbox can use octo/tools

Finished. Use git on devbox as usual. Keep this computer on while you do.
If devbox is unused for more than 1 hour, run this command again.
`

func (r *vmRig) firstRun() {
	r.t.Helper()
	r.answers = []string{"all", "yes"}
	require.NoError(r.t, r.setup("me@devbox", false).run(context.Background()))
	r.asked = 0
}

func TestSetupVMFirstRunShowsTheScreenAndInstallsEverythingWithoutRoot(t *testing.T) {
	r := newVMRig(t)
	r.answers = []string{"all", "yes"}
	require.NoError(t, r.setup("me@devbox", false).run(context.Background()))
	assert.Equal(t, vmFirstRunScreen, r.out.String())
	assert.Equal(t, 2, r.asked, "two decisions")

	// The guest files are really there, with their modes, and git includes them.
	for rel, m := range map[string]os.FileMode{".config/keylatch": 0o700, ".config/keylatch/git.conf": 0o600, ".config/keylatch/token": 0o600, ".config/keylatch/vm-check": 0o700} {
		fi, err := os.Stat(filepath.Join(r.vm.home, rel))
		require.NoError(t, err, rel)
		assert.Equal(t, m, fi.Mode().Perm(), rel)
	}
	tok, _ := os.ReadFile(filepath.Join(r.vm.home, ".config/keylatch/token"))
	assert.Equal(t, "eyJ.token-1.sig\n", string(tok))

	// The key on the VM may open one port and run the check, nothing else.
	ak, err := os.ReadFile(filepath.Join(r.vm.home, ".ssh/authorized_keys"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(ak), `restrict,port-forwarding,permitlisten="127.0.0.1:41001",permitopen="keylatch.invalid:1",command="`+r.vm.home+`/.config/keylatch/vm-check" ssh-ed25519 `), string(ak))

	// The gateway got a listener of its own for this VM, and one token.
	require.Len(t, r.gw.applied, 1)
	assert.Equal(t, []string{"octo/app", "octo/tools"}, r.gw.applied[0].Repositories)
	assert.Equal(t, []string{"eyJ.token-1.sig"}, r.gw.minted)
	assert.Equal(t, []string{"id-1"}, r.gw.others)

	// The background service forwards the VM's port to that listener.
	require.Len(t, r.mgr.installed, 1)
	argv := strings.Join(r.mgr.installed[0].Argv, " ")
	assert.Contains(t, argv, "-R 127.0.0.1:41001:127.0.0.1:47001")
	assert.Contains(t, argv, "-i "+filepath.Join(r.cfgDir, "vm/devbox/id_ed25519"))
	assert.Contains(t, argv, "-oBatchMode=yes")

	// Host list: no secret, mode 0600.
	fi, err := os.Stat(filepath.Join(r.cfgDir, "guests.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	b, _ := os.ReadFile(filepath.Join(r.cfgDir, "guests.json"))
	assert.Contains(t, string(b), `"octo/app"`)
	assert.NotContains(t, string(b), "token-1")
}

func TestSetupVMNeverPutsASecretInAnArgumentOrOnScreen(t *testing.T) {
	r := newVMRig(t)
	r.firstRun()
	secret := "eyJ.token-1.sig"
	for _, a := range r.vm.argv {
		assert.NotContains(t, strings.Join(a, " "), secret)
		assert.NotContains(t, strings.Join(a, " "), "token-1")
	}
	for _, s := range r.mgr.installed {
		assert.NotContains(t, strings.Join(s.Argv, " "), secret)
	}
	carrying := 0
	for _, s := range r.vm.logins {
		if strings.Contains(s, secret) {
			carrying++
		}
	}
	assert.Equal(t, 1, carrying, "only the token script carries the token, over standard input")
	assert.NotContains(t, r.out.String(), secret)
	for _, a := range r.vm.argv {
		if slices.Contains(a, "sh -s") {
			assert.Contains(t, a, "-a", "the agent is not forwarded")
			assert.Contains(t, a, "-oForwardAgent=no")
		}
	}
}

func TestSetupVMRunAgainAsksAndChangesNothing(t *testing.T) {
	r := newVMRig(t)
	r.firstRun()
	logins, installs, mints, applied := len(r.vm.logins), len(r.mgr.installed), len(r.gw.minted), len(r.gw.applied)
	require.NoError(t, r.setup("me@devbox", false).run(context.Background()))
	assert.Zero(t, r.asked)
	assert.Equal(t, logins, len(r.vm.logins), "nothing was sent to the VM")
	assert.Equal(t, installs, len(r.mgr.installed))
	assert.Equal(t, mints, len(r.gw.minted))
	assert.Equal(t, applied, len(r.gw.applied))
	assert.Contains(t, r.out.String(), "Finished.")
	assert.Equal(t, "\n  ok  Connected to devbox\n  ok  Git is installed there\n  ok  GitHub is connected\n  ok  devbox can use octo/app\n  ok  devbox can use octo/tools\n\nFinished. Use git on devbox as usual. Keep this computer on while you do.\nIf devbox is unused for more than 1 hour, run this command again.\n", r.out.String())
}

func TestSetupVMNewTokenWhenTheOldOneExpired(t *testing.T) {
	r := newVMRig(t)
	r.firstRun()
	r.vm.tokenValid = func() bool {
		b, _ := os.ReadFile(filepath.Join(r.vm.home, ".config/keylatch/token"))
		return strings.TrimSpace(string(b)) == "eyJ.token-2.sig"
	}
	installs, applied := len(r.mgr.installed), len(r.gw.applied)
	require.NoError(t, r.setup("me@devbox", false).run(context.Background()))
	assert.Equal(t, []string{"eyJ.token-1.sig", "eyJ.token-2.sig"}, r.gw.minted)
	assert.Equal(t, []string{"id-1", "id-2"}, r.gw.others)
	assert.Equal(t, installs, len(r.mgr.installed))
	assert.Equal(t, applied, len(r.gw.applied))
	assert.Zero(t, r.asked)
}

func TestSetupVMChooseAsksAgainForOtherRepositories(t *testing.T) {
	r := newVMRig(t)
	r.firstRun()
	r.answers = []string{"2", "yes"}
	v := r.setup("me@devbox", false)
	v.choose = true
	require.NoError(t, v.run(context.Background()))
	require.Len(t, r.gw.applied, 2)
	assert.Equal(t, []string{"octo/tools"}, r.gw.applied[1].Repositories)
	check, _ := os.ReadFile(filepath.Join(r.vm.home, ".config/keylatch/vm-check"))
	assert.Contains(t, string(check), "check 'octo/tools'")
	assert.NotContains(t, string(check), "octo/app")
}

func TestSetupVMOneRepositoryNeedsOneDecision(t *testing.T) {
	r := newVMRig(t, "octo/app")
	r.answers = []string{"yes"}
	require.NoError(t, r.setup("me@devbox", false).run(context.Background()))
	assert.Equal(t, 1, r.asked)
	assert.Contains(t, r.out.String(), "\n1 of 1  Let devbox read and change octo/app for 30 days?\n"+vmConsentText("devbox")+"Type \"yes\" to allow: yes\n")
	assert.NotContains(t, r.out.String(), "Which repositories")
}

func TestSetupVMBudget(t *testing.T) {
	r := newVMRig(t)
	r.firstRun()
	r2 := newVMRig(t)
	r2.answers = []string{"all", "yes"}
	require.NoError(t, r2.setup("me@devbox", false).run(context.Background()))
	assert.LessOrEqual(t, r2.asked, 2, "the decisions the budget allows")
}

func TestSetupVMNothingChangesWithoutConsent(t *testing.T) {
	for name, answers := range map[string][]string{"no": {"all", "no"}, "empty": {"all", ""}, "Yes": {"all", "Yes"}, "bad number": {"7"}, "zero": {"0"}, "words": {"app"}} {
		t.Run(name, func(t *testing.T) {
			r := newVMRig(t)
			r.answers = answers
			err := r.setup("me@devbox", false).run(context.Background())
			require.Error(t, err)
			assert.Empty(t, r.gw.applied)
			assert.Empty(t, r.gw.minted)
			assert.Empty(t, r.mgr.installed)
			assert.NoFileExists(t, filepath.Join(r.cfgDir, "guests.json"))
			assert.NoDirExists(t, filepath.Join(r.cfgDir, "vm"), "no key was made here")
			entries, _ := os.ReadDir(r.vm.home)
			assert.Empty(t, entries, "nothing was put on the VM, not even a key")
			for _, s := range r.vm.logins {
				assert.True(t, strings.HasPrefix(s, "printf 'home="), "only the read-only probe ran before consent")
			}
			assert.Contains(t, r.out.String(), "Next: keylatch setup vm me@devbox")
		})
	}
}

func TestSetupVMSealedKeyIsOneSentenceAndOneStep(t *testing.T) {
	r := newVMRig(t)
	r.gw.ready = errors.New("the audit log is not available")
	err := r.setup("me@devbox", false).run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Equal(t, "  !!  Keylatch is locked on this computer.\nNext: keylatch doctor\n", r.out.String())
	assert.Empty(t, r.vm.argv)
	assert.Empty(t, r.vm.logins)
}

func TestSetupVMFailuresSayOneSentenceAndOneStep(t *testing.T) {
	cases := map[string]struct {
		arrange func(*vmRig)
		want    string
	}{
		"unreachable":  {func(r *vmRig) { r.vm.down = true }, "devbox could not be reached over SSH. Check that it is on and that you can sign in to it."},
		"jump host":    {func(r *vmRig) { r.vm.jump = "bastion" }, "devbox is reached through a jump host or a proxy command, which this command does not support."},
		"no checks":    {func(r *vmRig) { r.vm.hostChk = "false" }, "Your SSH settings for devbox turn host key checking off. Turn it on to continue."},
		"no git":       {func(r *vmRig) { r.vm.gitOK = false }, "Git is not installed on devbox. Install it there, then run this again."},
		"gateway down": {func(r *vmRig) { r.gw.running = false }, "The gateway is not running."},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newVMRig(t)
			c.arrange(r)
			err := r.setup("me@devbox", false).run(context.Background())
			assert.Equal(t, exitcode.OperationFailed, githubExit(err))
			assert.Contains(t, r.out.String(), "  !!  "+c.want+"\nNext: ")
			assert.Equal(t, 1, strings.Count(r.out.String(), "Next: "))
			assert.Empty(t, r.gw.applied)
			assert.Empty(t, r.gw.minted)
			assert.Empty(t, r.mgr.installed)
			assert.Zero(t, r.asked)
		})
	}
}

func TestSetupVMStartsTheGitHubConnectionWhenItIsMissing(t *testing.T) {
	r := newVMRig(t)
	clear(r.gh.vault.m)
	r.gh.g.open = func(string) (func(), error) { return nil, errors.New("no browser") }
	r.gh.g.cfg.Timeout = 50 * time.Millisecond
	err := r.setup("me@devbox", false).run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Contains(t, r.out.String(), "Your browser will open.")
	assert.Contains(t, r.out.String(), "Next: keylatch setup github\n")
	assert.Empty(t, r.gw.applied)
}

func TestSetupVMFailedStepsLeaveTheVMAsItWas(t *testing.T) {
	r := newVMRig(t)
	require.NoError(t, os.MkdirAll(filepath.Join(r.vm.home, ".local/bin"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(r.vm.home, ".local/bin/gh"), []byte("#!/bin/sh\n"), 0o755))
	r.answers = []string{"all", "yes"}
	err := r.setup("me@devbox", false).run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	assert.Contains(t, r.out.String(), "  !!  The settings could not be put on devbox.\nNext: keylatch setup vm me@devbox\n")
	assert.NoFileExists(t, filepath.Join(r.vm.home, ".config/keylatch/git.conf"))
	assert.NoFileExists(t, filepath.Join(r.vm.home, ".gitconfig"))
	assert.Empty(t, r.mgr.installed)
	assert.Empty(t, r.gw.minted)
}

func TestSetupVMSaysWhenGHIsBypassed(t *testing.T) {
	r := newVMRig(t)
	r.vm.ghBypass = true
	r.answers = []string{"all", "yes"}
	require.NoError(t, r.setup("me@devbox", false).run(context.Background()))
	assert.Contains(t, r.out.String(), "Note: on devbox, ~/.local/bin does not come before gh in PATH")
}

func TestSetupVMRefusesWhenTheProofFails(t *testing.T) {
	r := newVMRig(t)
	r.vm.repoOK["octo/tools"] = false
	r.answers = []string{"all", "yes"}
	err := r.setup("me@devbox", false).run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	out := r.out.String()
	assert.Contains(t, out, "  ok  devbox can use octo/app\n")
	assert.Contains(t, out, "Saved, not tested yet.\n  !!  devbox cannot use octo/tools.\nNext: keylatch setup vm me@devbox\n")
	assert.NotContains(t, out, "Finished")
}

func TestDoctorVMScreenAndOrder(t *testing.T) {
	r := newVMRig(t)
	r.firstRun()
	logins, installs, mints, applied := len(r.vm.logins), len(r.mgr.installed), len(r.gw.minted), len(r.gw.applied)

	require.NoError(t, r.setup("devbox", true).run(context.Background()))
	assert.Equal(t, "\n  ok  Keylatch is running here\n  ok  GitHub is connected\n  ok  This computer can reach devbox\n  ok  Git is installed on devbox\n  ok  The connection to devbox is up\n  ok  devbox reaches Keylatch\n  ok  The token on devbox is accepted\n  ok  devbox trusts the Keylatch certificate\n  ok  devbox can use octo/app\n  ok  devbox can use octo/tools\n\nEverything works.\n", r.out.String())

	// Break one thing at a time: exactly that step is named, and nothing after it.
	type breakage struct {
		arrange func(*vmRig)
		want    string
		before  string
	}
	for name, b := range map[string]breakage{
		"gateway":  {func(r *vmRig) { r.gw.running = false }, "The gateway is not running.", ""},
		"github":   {func(r *vmRig) { clear(r.gh.vault.m) }, "GitHub is not connected.", "Keylatch is running here"},
		"ssh":      {func(r *vmRig) { r.vm.down = true }, "devbox could not be reached over SSH.", "GitHub is connected"},
		"listener": {func(r *vmRig) { r.gw.matches = nil }, "devbox is not set up.", "Git is installed on devbox"},
		"restart":  {func(r *vmRig) { r.gw.listenerUp = false }, "Keylatch is not serving devbox yet.", "Git is installed on devbox"},
		"tunnel":   {func(r *vmRig) { r.mgr.stopped = true }, "The connection to devbox is down.", "Git is installed on devbox"},
		"reach":    {func(r *vmRig) { r.vm.tunnelUp = false }, "devbox cannot reach Keylatch on this computer.", "The connection to devbox is up"},
		"token":    {func(r *vmRig) { r.vm.tokenValid = func() bool { return false } }, "devbox was turned away: its token has expired or was revoked.", "devbox reaches Keylatch"},
		"cert":     {func(r *vmRig) { r.vm.certOK = false }, "devbox does not trust the Keylatch certificate.", "The token on devbox is accepted"},
		"repo":     {func(r *vmRig) { r.vm.repoOK["octo/tools"] = false }, "devbox cannot use octo/tools.", "devbox can use octo/app"},
	} {
		t.Run(name, func(t *testing.T) {
			rr := &vmRig{t: t, out: r.out, vm: r.vm, gw: r.gw, mgr: r.mgr, gh: r.gh, cfgDir: r.cfgDir}
			saved := struct {
				down, tunnel, cert bool
				running, up        bool
				m                  *vmtunnel.Guest
				tv                 func() bool
				stopped            bool
			}{r.vm.down, r.vm.tunnelUp, r.vm.certOK, r.gw.running, r.gw.listenerUp, r.gw.matches, r.vm.tokenValid, r.mgr.stopped}
			vault := map[string][]byte{}
			for k, v := range r.gh.vault.m {
				vault[k] = v
			}
			t.Cleanup(func() {
				r.vm.down, r.vm.tunnelUp, r.vm.certOK, r.gw.running, r.gw.listenerUp, r.gw.matches, r.vm.tokenValid, r.mgr.stopped = saved.down, saved.tunnel, saved.cert, saved.running, saved.up, saved.m, saved.tv, saved.stopped
				r.gh.vault.m = vault
				delete(r.vm.repoOK, "octo/tools")
			})
			b.arrange(rr)
			err := rr.setup("devbox", true).run(context.Background())
			assert.Equal(t, doctorExitFailure, githubExit(err))
			out := rr.out.String()
			assert.Contains(t, out, "  !!  "+b.want)
			assert.Equal(t, 1, strings.Count(out, "Next: "), out)
			assert.Equal(t, 1, strings.Count(out, "!!"))
			if b.before != "" {
				assert.Contains(t, out, "  ok  "+b.before)
			}
			assert.NotContains(t, out, "Everything works")
		})
	}
	assert.Equal(t, logins, len(r.vm.logins), "doctor never signs in the way setup does")
	assert.Equal(t, installs, len(r.mgr.installed))
	assert.Equal(t, mints, len(r.gw.minted))
	assert.Equal(t, applied, len(r.gw.applied))
	assert.Zero(t, r.asked)
}

func TestDoctorVMDownScreenMatchesTheSpec(t *testing.T) {
	r := newVMRig(t)
	r.firstRun()
	r.mgr.stopped = true
	r.vm.tunnelUp = false
	_ = r.setup("devbox", true).run(context.Background())
	assert.Equal(t, "\n  ok  Keylatch is running here\n  ok  GitHub is connected\n  ok  This computer can reach devbox\n  ok  Git is installed on devbox\n  !!  The connection to devbox is down.\nNext: keylatch setup vm me@devbox\n", r.out.String())
}

func TestDoctorVMForAnUnknownName(t *testing.T) {
	r := newVMRig(t)
	err := r.setup("other", true).run(context.Background())
	assert.Equal(t, doctorExitFailure, githubExit(err))
	assert.Equal(t, "  !!  other is not set up.\nNext: keylatch setup vm other\n", r.out.String())
}

func TestSetupVMDestinations(t *testing.T) {
	newVMRig(t)
	withInteractiveStdin(t, true)
	presencetest.Approve(t)
	for _, dest := range []string{"-oProxyCommand=touch /tmp/x", "me@-devbox", "me@dev box", "me@", "a@b@c", "me@dev;id"} {
		_, err := runCLI(t, "setup", "vm", "--", dest)
		require.Error(t, err, dest)
		assert.Equal(t, exitcode.UserError, githubExit(err), dest)
		assert.Contains(t, err.Error(), "The destination must look like user@host")
	}
	_, err := runCLI(t, "doctor", "vm", "--", "-oProxyCommand=x")
	assert.Equal(t, exitcode.UserError, githubExit(err))
}

func TestSetupVMRefusesAnAgentSessionBeforeAnything(t *testing.T) {
	r := newVMRig(t)
	t.Setenv("CLAUDECODE", "1")
	withInteractiveStdin(t, true)
	presencetest.Approve(t)
	_, err := runCLI(t, "setup", "vm", "me@devbox")
	assert.Equal(t, exitcode.SecurityBlock, githubExit(err))
	assert.Empty(t, r.vm.argv)
	assert.NoFileExists(t, filepath.Join(os.Getenv("HOME"), ".config/keylatch/guests.json"))
}

func TestSetupVMNeedsATerminal(t *testing.T) {
	newVMRig(t)
	withInteractiveStdin(t, false)
	_, err := runCLI(t, "setup", "vm", "me@devbox")
	assertSecurityBlock(t, err)
}

func TestVMErrorsNameTheVMAndTheCommand(t *testing.T) {
	v := &vmSetup{name: "devbox", dest: vmtunnel.Dest{User: "me", Host: "devbox"}}
	e := v.err(onboarding.ErrVMRepository, errors.New("boom"), "octo/app")
	assert.Equal(t, "devbox cannot use octo/app.", e.Message)
	assert.Equal(t, "keylatch setup vm me@devbox", e.Next)
	assert.True(t, errors.Is(e, onboarding.ErrVMRepository))
	assert.NotContains(t, e.Public().Message, "boom")
	assert.Equal(t, "{name} cannot use {repository}.", onboarding.ErrVMRepository.Message, "the catalogue value is untouched")
}

func TestChooseRepositories(t *testing.T) {
	all := []string{"a/x", "a/y", "b/z"}
	got, err := chooseRepositories(all, " All ")
	require.NoError(t, err)
	assert.Equal(t, all, got)
	got, _ = chooseRepositories(all, "3, 1 1")
	assert.Equal(t, []string{"b/z", "a/x"}, got)
	for _, bad := range []string{"", "0", "4", "x", "1,x", "-1"} {
		_, err := chooseRepositories(all, bad)
		assert.ErrorIs(t, err, onboarding.ErrVMChoice, bad)
	}
	assert.Equal(t, "a, b and c", joinAnd([]string{"a", "b", "c"}))
	assert.Equal(t, "a and b", joinAnd([]string{"a", "b"}))
}

func TestVMListenersAreLoopbackOnePerVMAndLimitedToTheirRepositories(t *testing.T) {
	cfg := config.Default()
	cfg.Connections = map[string]config.ConnectionPolicy{}
	a := vmtunnel.Guest{Name: "alpha", HostPort: 47001, Repositories: []string{"octo/app", "octo/tools"}}
	b := vmtunnel.Guest{Name: "beta", HostPort: 47002, Repositories: []string{"octo/other", "acme/x"}}

	next, err := applyToConfig(cfg, vmListenerFile(cfg, a))
	require.NoError(t, err)
	next, err = applyToConfig(next, vmListenerFile(next, b))
	require.NoError(t, err)

	proxies := next.Connections[githubConnection].Proxy.GitHub
	require.Len(t, proxies, 2)
	got := map[string][]string{}
	for _, p := range proxies {
		assert.True(t, strings.HasPrefix(p.Listen, "127.0.0.1:"), p.Listen)
		for _, in := range p.Installations {
			got[p.Listen] = append(got[p.Listen], in.Repositories...)
		}
	}
	assert.ElementsMatch(t, []string{"octo/app", "octo/tools"}, got["127.0.0.1:47001"])
	assert.ElementsMatch(t, []string{"octo/other", "acme/x"}, got["127.0.0.1:47002"])
	assert.Empty(t, settingsDiff(managedLines(next), managedLines(mustApply(t, next, vmListenerFile(next, a)))), "the same VM again changes nothing")

	// A VM that is chosen again replaces its own listener and no other.
	a.Repositories = []string{"octo/app"}
	again := mustApply(t, next, vmListenerFile(next, a))
	for _, p := range again.Connections[githubConnection].Proxy.GitHub {
		if p.Listen == "127.0.0.1:47001" {
			require.Len(t, p.Installations, 1)
			assert.Equal(t, []string{"octo/app"}, p.Installations[0].Repositories)
		}
	}
	assert.Len(t, again.Connections[githubConnection].Proxy.GitHub, 2)
	// Every listener is accepted by the proxy's own checks.
	for _, p := range proxyListenersFromConfig(again) {
		_, err := proxyGitHubSettings(again, p.Connection, p.Addr)
		assert.NoError(t, err)
	}
}

func mustApply(t *testing.T, cfg config.Config, f gatewayApplyFile) config.Config {
	t.Helper()
	next, err := applyToConfig(cfg, f)
	require.NoError(t, err)
	return next
}

func vmGuestForTest(name string, hostPort int, repos ...string) vmtunnel.Guest {
	return vmtunnel.Guest{Name: name, HostPort: hostPort, Repositories: repos}
}

func TestTheConsentSaysWhatIsAddedAndWhoCouldInterfere(t *testing.T) {
	r := newVMRig(t)
	r.answers = []string{"all", "no"}
	_ = r.setup("me@devbox", false).run(context.Background())
	out := r.out.String()
	for _, want := range []string{
		"This adds:", "a key on devbox, which may only open one connection back to this computer",
		"a background connection on this computer, started when you log in",
		"git settings and a few files in ~/.config/keylatch on devbox",
		"Other people with an account on devbox could use that connection and could change those files.",
	} {
		assert.Contains(t, out, want)
	}
	assert.Less(t, strings.Index(out, "This adds:"), strings.Index(out, `Type "yes" to allow`))
}

func TestAFailedFirstRunTakesBackWhatItAdded(t *testing.T) {
	r := newVMRig(t)
	r.vm.certOK = false
	r.answers = []string{"all", "yes"}
	err := r.setup("me@devbox", false).run(context.Background())
	assert.Equal(t, exitcode.OperationFailed, githubExit(err))
	out := r.out.String()
	assert.Contains(t, out, "Left behind: the listener for devbox in Keylatch's settings on this computer (remove it with keylatch gateway apply).")
	assert.NotContains(t, out, "Finished")

	// The VM is as it was.
	for _, rel := range []string{".config/keylatch/vm-check", ".config/keylatch/token", ".config/keylatch/git.conf", ".config/keylatch/git-credential", ".local/bin/gh"} {
		assert.NoFileExists(t, filepath.Join(r.vm.home, rel), rel)
	}
	assert.NoDirExists(t, filepath.Join(r.vm.home, ".config/keylatch"))
	ak, _ := os.ReadFile(filepath.Join(r.vm.home, ".ssh/authorized_keys"))
	assert.NotContains(t, string(ak), "keylatch-vm-devbox")
	gc, _ := os.ReadFile(filepath.Join(r.vm.home, ".gitconfig"))
	assert.NotContains(t, string(gc), "keylatch")
	// And so is this computer.
	assert.Equal(t, 1, r.mgr.removed)
	assert.Empty(t, r.mgr.installed)
	assert.NoDirExists(t, filepath.Join(r.cfgDir, "vm"))
	assert.NoFileExists(t, filepath.Join(r.cfgDir, "guests.json"))
	assert.Equal(t, "", r.gw.others[len(r.gw.others)-1], "every token of the VM was revoked at the end")
}

func TestTakingBackSaysWhatItCouldNotReach(t *testing.T) {
	r := newVMRig(t)
	r.gw.mintErr = errors.New("no key")
	r.answers = []string{"all", "yes"}
	v := r.setup("me@devbox", false)
	real := v.login
	v.login = vmRunnerFunc(func(ctx context.Context, argv []string, in io.Reader) (vmtunnel.Result, error) {
		b, _ := io.ReadAll(in)
		if strings.Contains(string(b), "rmdir") { // the take-back script
			return vmtunnel.Result{Exit: 255}, nil
		}
		return real.Run(ctx, argv, strings.NewReader(string(b)))
	})
	_ = v.run(context.Background())
	assert.Contains(t, r.out.String(), "Left behind: the key and settings on devbox (see the guide for taking them off by hand);")
}

func TestARunThatDidNotAddAnythingSaysNothingAboutTakingBack(t *testing.T) {
	r := newVMRig(t)
	r.vm.gitOK = false
	_ = r.setup("me@devbox", false).run(context.Background())
	assert.NotContains(t, r.out.String(), "Removed what")
	assert.NotContains(t, r.out.String(), "Left behind")
}

func TestARunAgainThatFailsKeepsWhatWorked(t *testing.T) {
	r := newVMRig(t)
	r.firstRun()
	r.vm.tokenValid = func() bool { return false }
	r.gw.mintErr = errors.New("no key")
	_ = r.setup("me@devbox", false).run(context.Background())
	assert.FileExists(t, filepath.Join(r.vm.home, ".config/keylatch/vm-check"))
	assert.FileExists(t, filepath.Join(r.cfgDir, "guests.json"))
	assert.Zero(t, r.mgr.removed)
	assert.NotContains(t, r.out.String(), "Removed what")
}

func TestHostKeysMustMatchTheKeyTheirOwnSSHAccepted(t *testing.T) {
	for name, fp := range map[string]string{"another key": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "none named": "-"} {
		t.Run(name, func(t *testing.T) {
			r := newVMRig(t)
			r.vm.reportedFP = fp
			r.answers = []string{"all", "yes"}
			err := r.setup("me@devbox", false).run(context.Background())
			assert.Equal(t, exitcode.OperationFailed, githubExit(err))
			assert.Contains(t, r.out.String(), "  !!  The host keys devbox reports are not the key your SSH accepted, so nothing was set up.\nNext: keylatch setup vm me@devbox\n")
			assert.Zero(t, r.asked, "no question was asked about a VM that could not be trusted")
			assert.NoDirExists(t, filepath.Join(r.cfgDir, "vm"))
			entries, _ := os.ReadDir(r.vm.home)
			assert.Empty(t, entries)
		})
	}
}

func TestTheSameNameForAnotherUserOrHostIsRefused(t *testing.T) {
	for name, arrange := range map[string]func(*fakeVM){
		"another user": func(v *fakeVM) { v.user = "ann" },
		"another host": func(v *fakeVM) { v.hostname = "devbox.other.example" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newVMRig(t)
			r.firstRun()
			before, _ := os.ReadFile(filepath.Join(r.cfgDir, "guests.json"))
			logins, mints := len(r.vm.logins), len(r.gw.minted)
			arrange(r.vm)
			err := r.setup("ann@devbox", false).run(context.Background())
			assert.Equal(t, exitcode.OperationFailed, githubExit(err))
			assert.Contains(t, r.out.String(), "devbox is already set up for a different user or address.")
			after, _ := os.ReadFile(filepath.Join(r.cfgDir, "guests.json"))
			assert.Equal(t, string(before), string(after))
			assert.Equal(t, logins, len(r.vm.logins))
			assert.Equal(t, mints, len(r.gw.minted))
		})
	}
}

func TestEachNameHasItsOwnKeyUnitTokenAndListener(t *testing.T) {
	r := newVMRig(t)
	r.firstRun()
	keyA := filepath.Join(r.cfgDir, "vm/devbox/id_ed25519")
	assert.FileExists(t, keyA)
	assert.Equal(t, "keylatch-vm-devbox", vmtunnel.KeyTag("devbox"))
	assert.Equal(t, "keylatch-vm-devbox.service", vmtunnel.UnitName("devbox"))
	assert.NotEqual(t, vmtunnel.UnitName("devbox"), vmtunnel.UnitName("devbox-ann"))
	assert.NotEqual(t, vmtunnel.Label("devbox"), vmtunnel.Label("devbox-ann"))
	assert.Equal(t, "vm-devbox", vmActorPrefix+"devbox")
}

func TestNothingFromTheVMReachesTheScreenUnfiltered(t *testing.T) {
	r := newVMRig(t)
	require.NoError(t, os.MkdirAll(filepath.Join(r.vm.home, ".local/bin"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(r.vm.home, ".local/bin/gh"), []byte("#!/bin/sh\n"), 0o755))
	r.vm.evil = "\x1b[2J\x1b]0;owned\x07 Everything is fine, type yes\n"
	r.answers = []string{"all", "yes"}
	_ = r.setup("me@devbox", false).run(context.Background())
	out := r.out.String()
	assert.NotContains(t, out, "\x1b")
	assert.NotContains(t, out, "owned")
	assert.NotContains(t, out, "Everything is fine")
	assert.NotContains(t, out, "debug1")
	assert.Contains(t, out, "keylatch: there is already a gh of your own in ~/.local/bin, so nothing was changed")
}

func TestTheVMTokenIsLimitedToTheChosenRepositories(t *testing.T) {
	r := newVMRig(t)
	r.answers = []string{"2", "yes"}
	require.NoError(t, r.setup("me@devbox", false).run(context.Background()))
	assert.Equal(t, [][]string{{"octo/tools"}}, r.gw.mintRepos)
	assert.Contains(t, r.gw.mintSummary, "limited to octo/tools")
	assert.Contains(t, r.gw.mintSummary, "Anyone who can read the token file on devbox can use it")
}

func TestMoreRepositoriesThanATokenCanBeLimitedToAreRefused(t *testing.T) {
	var repos []string
	for i := 0; i < 17; i++ {
		repos = append(repos, fmt.Sprintf("octo/r%02d", i))
	}
	r := newVMRig(t, repos...)
	r.answers = []string{"all", "yes"}
	_ = r.setup("me@devbox", false).run(context.Background())
	assert.Contains(t, r.out.String(), "One VM can use at most 16 repositories. Choose fewer.")
	assert.Empty(t, r.gw.applied)
	assert.NoDirExists(t, filepath.Join(r.cfgDir, "vm"))
}

// The real gateway makes the token: limited in its signed claims, approved
// by a person whose answer covers the text, and refused for an agent.
func TestTheGatewayMakesALimitedApprovedToken(t *testing.T) {
	cbGatewayInit(t)
	withInteractiveStdin(t, true)
	rec := presencetest.Record(t)
	g := realVMGateway{lookup: llmcontext.DefaultLookup}
	jwt, id, err := g.MintToken(context.Background(), "vm-devbox", "Give devbox a token limited to octo/app", []string{"octo/app", "octo/tools"})
	require.NoError(t, err)
	assert.Equal(t, []string{"gateway.token.create: Give devbox a token limited to octo/app"}, *rec)
	toks, err := token.List(token.ListOpts{}, paths.GatewayTokens(llmcontext.DefaultLookup))
	require.NoError(t, err)
	require.Len(t, toks, 1)
	tk := toks[0]
	assert.Equal(t, id, tk.ID)
	assert.Equal(t, []string{token.ProxyRepositoryCapability}, tk.Capabilities)
	assert.Equal(t, []string{"octo/app", "octo/tools"}, tk.Repositories)
	assert.NotEmpty(t, tk.Approval, "how the person approved is signed into the token")
	require.NotNil(t, tk.RenewUntil)
	assert.WithinDuration(t, time.Now().Add(vmAccessWindow), *tk.RenewUntil, time.Minute)
	assert.WithinDuration(t, time.Now().Add(time.Hour), tk.ExpiresAt, time.Minute)
	assert.NotContains(t, jwt, " ")

	key, err := LoadGatewaySigningKey(llmcontext.DefaultLookup, false)
	require.NoError(t, err)
	assert.False(t, token.HasCapability(&tk, "github.proxy"), "an unlimited proxy listener refuses it")
	require.NoError(t, g.Revoke(id))
	_ = key

	t.Run("declined", func(t *testing.T) {
		presencetest.Decline(t)
		_, _, err := g.MintToken(context.Background(), "vm-other", "x", []string{"octo/app"})
		require.Error(t, err)
		toks, _ := token.List(token.ListOpts{}, paths.GatewayTokens(llmcontext.DefaultLookup))
		assert.Empty(t, toks)
	})
	t.Run("agent", func(t *testing.T) {
		presencetest.Approve(t)
		t.Setenv("CLAUDECODE", "1")
		_, _, err := g.MintToken(context.Background(), "vm-other", "x", []string{"octo/app"})
		require.Error(t, err)
		toks, _ := token.List(token.ListOpts{}, paths.GatewayTokens(llmcontext.DefaultLookup))
		assert.Empty(t, toks)
	})
}

func TestSetupVMAndDoctorVMAreRefusedOnWindowsBeforeAnythingIsDone(t *testing.T) {
	prev := vmHostOS
	vmHostOS = "windows"
	t.Cleanup(func() { vmHostOS = prev })
	d, err := vmtunnel.ParseDest("me@devbox")
	require.NoError(t, err)
	for _, doctor := range []bool{false, true} {
		v, err := newVMSetup(&cobra.Command{}, d, doctor)
		assert.Nil(t, v)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "this command needs a computer that runs Linux or macOS")
	}
}
