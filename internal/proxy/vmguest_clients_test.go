package proxy_test

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/vmguest"
	"github.com/keylatch/keylatch/internal/vmtunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A clean home folder plus the files of internal/vmguest is all real git and gh
// need to reach the fake GitHub through the loopback listener.
func TestRealGitAndGhWithGuestFiles(t *testing.T) {
	e := newRealEnv(t)
	listener := e.relay.ln.Addr().String()
	require.True(t, netip.MustParseAddrPort(listener).Addr().IsLoopback())

	guest := t.TempDir()
	cfg := vmguest.Config{
		Home: guest, Owners: []string{"acme", "globex"},
		Repositories: []string{"acme/widgets", "acme/tools", "globex/gadgets"},
		Listener:     listener, CAPEM: mustRead(t, e.caPath),
	}
	if gh, ok := lookPath("gh"); ok {
		cfg.GHPath = gh
	}
	installGuest(t, cfg, realProxyTk)

	// Only HOME is set: git finds its settings in ~/.gitconfig, as for a user.
	env := []string{"PATH=" + filepath.Join(guest, ".local/bin") + ":" + os.Getenv("PATH"), "HOME=" + guest, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=/bin/false", "LC_ALL=C",
		"GIT_AUTHOR_NAME=Guest", "GIT_AUTHOR_EMAIL=guest@example.test", "GIT_COMMITTER_NAME=Guest", "GIT_COMMITTER_EMAIL=guest@example.test"}
	work := t.TempDir()
	var outputs []string
	gitRun := func(dir string, args ...string) cmdResult {
		res := run(t, dir, env, e.git, args...)
		outputs = append(outputs, res.all())
		return res
	}

	t.Run("clone_over_https_and_git_at_forms", func(t *testing.T) {
		for name, url := range map[string]string{
			"https":  "https://github.com/acme/widgets.git",
			"scp":    "git@github.com:acme/widgets.git",
			"ssh":    "ssh://git@github.com/acme/widgets.git",
			"globex": "https://github.com/globex/gadgets.git",
		} {
			res := gitRun(work, "clone", url, filepath.Join(work, name))
			require.NoError(t, res.err, res.all())
			assert.FileExists(t, filepath.Join(work, name, "README.md"))
		}
	})

	t.Run("push_and_ls_remote", func(t *testing.T) {
		clone := filepath.Join(work, "https")
		require.NoError(t, os.WriteFile(filepath.Join(clone, "guest.txt"), []byte("hi\n"), 0o600))
		for _, args := range [][]string{{"checkout", "-q", "-b", "guest"}, {"add", "."}, {"commit", "-q", "-m", "guest"}} {
			res := gitRun(clone, args...)
			require.NoError(t, res.err, res.all())
		}
		res := gitRun(clone, "push", "origin", "guest")
		require.NoError(t, res.err, res.all())
		res = gitRun(work, "ls-remote", "git@github.com:acme/tools.git")
		require.NoError(t, res.err, res.all())
		assert.Contains(t, res.stdout, "refs/heads/main")
	})

	t.Run("repository_outside_the_list_is_refused_by_the_proxy", func(t *testing.T) {
		res := gitRun(work, "clone", "https://github.com/acme/secret.git", filepath.Join(work, "secret"))
		require.Error(t, res.err)
		assert.Contains(t, res.stderr, "403")
	})

	t.Run("owner_that_is_not_chosen_does_not_use_the_proxy", func(t *testing.T) {
		before := e.relay.conns.Load()
		res := gitRun(work, "ls-remote", "https://github.com/other/x.git")
		require.Error(t, res.err)
		assert.Equal(t, before, e.relay.conns.Load(), "no connection to the listener")
	})

	t.Run("gh_picks_the_owner", func(t *testing.T) {
		requireBinary(t, "gh")
		cfgDir := filepath.Join(work, "gh-config")
		require.NoError(t, os.MkdirAll(cfgDir, 0o700))
		ghEnv := append(append([]string(nil), env...), "GH_CONFIG_DIR="+cfgDir, "GH_NO_UPDATE_NOTIFIER=1", "GH_PROMPT_DISABLED=1", "NO_COLOR=1", "GH_NO_EXTENSION_UPDATE_NOTIFIER=1")
		ghRun := func(dir string, extra []string, args ...string) cmdResult {
			res := run(t, dir, append(append([]string(nil), ghEnv...), extra...), filepath.Join(guest, ".local/bin/gh"), args...)
			outputs = append(outputs, res.all())
			return res
		}
		for name, tc := range map[string]struct {
			dir   string
			extra []string
			args  []string
			want  string
		}{
			"api path acme":   {work, nil, []string{"api", "repos/acme/widgets"}, "acme/widgets"},
			"api path globex": {work, nil, []string{"api", "repos/globex/gadgets"}, "globex/gadgets"},
			"repo flag":       {work, nil, []string{"pr", "list", "-R", "globex/gadgets", "--json", "number"}, "["},
			"env":             {work, []string{"GH_REPO=globex/gadgets"}, []string{"api", "repos/globex/gadgets"}, "globex/gadgets"},
			"origin acme":     {filepath.Join(work, "scp"), nil, []string{"pr", "list", "--json", "number"}, "["},
			"origin globex":   {filepath.Join(work, "globex"), nil, []string{"pr", "list", "--json", "number"}, "["},
		} {
			res := ghRun(tc.dir, tc.extra, tc.args...)
			require.NoError(t, res.err, name+": "+res.all())
			assert.Contains(t, res.stdout, tc.want, name)
		}
		res := ghRun(work, nil, "api", "repos/other/x")
		require.Error(t, res.err)
		assert.Contains(t, res.stderr, "no access to the owner")

		// The proxy swapped in each owner's own installation token.
		for _, r := range e.fake.requests() {
			if r.Host != "github.com" && strings.HasPrefix(r.Path, "/repos/globex/") {
				assert.Equal(t, "Bearer "+globexToken, r.Header.Get("Authorization"))
			}
		}
	})

	t.Run("token_is_only_in_its_file", func(t *testing.T) {
		require.NoError(t, filepath.WalkDir(guest, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(p, "/.config/keylatch/token") || strings.Contains(p, "/.git/") {
				return err
			}
			b, rerr := os.ReadFile(p)
			require.NoError(t, rerr)
			assert.NotContains(t, string(b), realProxyTk, p)
			return nil
		}))
		for _, o := range outputs {
			assert.NotContains(t, o, realProxyTk)
		}
		noSecretsIn(t, "proxy log", e.logs.String())
	})

	t.Run("install_twice_changes_nothing", func(t *testing.T) {
		before := snapshot(t, guest)
		installGuest(t, cfg, realProxyTk)
		assert.Equal(t, before, snapshot(t, guest))
	})
	t.Run("check_script_tells_what_works_and_what_does_not", func(t *testing.T) {
		cfg := cfg
		cfg.Repositories = []string{"acme/widgets", "acme/secret", "globex/gadgets"}
		script, err := vmtunnel.CheckScript(cfg)
		require.NoError(t, err)
		checkPath := filepath.Join(guest, ".config/keylatch/vm-check")
		require.NoError(t, os.WriteFile(checkPath, []byte(script), 0o700))
		out := run(t, work, env, checkPath)
		require.NoError(t, out.err, out.all())
		c := vmtunnel.ParseCheck([]byte(out.stdout))
		assert.True(t, c.Git && c.Files && c.TokenFile && c.Reach && c.Token && c.Cert, out.stdout)
		assert.Equal(t, map[string]bool{"acme/widgets": true, "acme/secret": false, "globex/gadgets": true}, c.Repos)
		assert.NotContains(t, out.all(), realProxyTk)

		// A token the listener does not know is turned away, and the
		// certificate is only blamed when it is the problem.
		require.NoError(t, os.WriteFile(filepath.Join(guest, ".config/keylatch/token"), []byte("not-the-token\n"), 0o600))
		c = vmtunnel.ParseCheck([]byte(run(t, work, env, checkPath).stdout))
		assert.True(t, c.Reach)
		assert.False(t, c.Token)
		assert.False(t, c.Repos["acme/widgets"])
		require.NoError(t, os.WriteFile(filepath.Join(guest, ".config/keylatch/token"), []byte(realProxyTk+"\n"), 0o600))

		require.NoError(t, os.WriteFile(filepath.Join(guest, ".config/keylatch/proxy-ca.pem"), mustRead(t, e.caPath)[:0], 0o644))
		c = vmtunnel.ParseCheck([]byte(run(t, work, env, checkPath).stdout))
		assert.True(t, c.Reach && c.Token)
		assert.False(t, c.Cert, "a certificate the VM does not trust")
	})

}

// installGuest runs the install and token scripts the way ssh does: as sh,
// with the script on standard input and only HOME and PATH in the environment.
func installGuest(t *testing.T, cfg vmguest.Config, tok string) {
	t.Helper()
	check, err := vmtunnel.CheckScript(cfg)
	require.NoError(t, err)
	install, err := vmtunnel.InstallScript(cfg, check)
	require.NoError(t, err)
	tokenScript, err := vmtunnel.TokenScript(cfg.Home, tok)
	require.NoError(t, err)
	for _, sc := range []string{install, tokenScript} {
		cmd := exec.Command("sh", "-s")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + cfg.Home, "GIT_CONFIG_NOSYSTEM=1"}
		cmd.Stdin = strings.NewReader(sc)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.Contains(p, "/.local/state") {
			return err
		}
		b, rerr := os.ReadFile(p)
		fi, _ := d.Info()
		out[p] = fmt.Sprintf("%o %s", fi.Mode().Perm(), b)
		return rerr
	}))
	return out
}

func lookPath(name string) (string, bool) {
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, true
		}
	}
	return "", false
}
