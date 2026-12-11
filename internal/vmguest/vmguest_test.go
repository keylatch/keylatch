package vmguest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func testCA(t *testing.T, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func goodConfig(t *testing.T, home string) Config {
	return Config{
		Home: home, Owners: []string{"acme", "Globex-Co"},
		Repositories: []string{"acme/widgets", "globex-co/gadgets.v2"},
		Listener:     "127.0.0.1:7879", CAPEM: testCA(t, true), GHPath: "/usr/bin/gh",
	}
}

func TestRenderGolden(t *testing.T) {
	cfg := goodConfig(t, "/home/dev")
	cfg.CAPEM = testCA(t, true)
	files, err := cfg.Render()
	require.NoError(t, err)
	require.Len(t, files, 4)
	for _, f := range files {
		name := strings.TrimPrefix(f.Path, "/home/dev/")
		name = strings.TrimPrefix(strings.ReplaceAll(name, "/", "_"), ".")
		if strings.HasSuffix(f.Path, "proxy-ca.pem") {
			assert.Equal(t, os.FileMode(0o644), f.Mode)
			assert.Equal(t, string(cfg.CAPEM), string(f.Content))
			continue
		}
		golden := filepath.Join("testdata", name+".golden")
		if *update {
			require.NoError(t, os.WriteFile(golden, f.Content, 0o644))
		}
		want, err := os.ReadFile(golden)
		require.NoError(t, err)
		assert.Equal(t, string(want), string(f.Content), f.Path)
	}
	modes := map[string]os.FileMode{}
	for _, f := range files {
		modes[filepath.Base(f.Path)] = f.Mode
	}
	assert.Equal(t, map[string]os.FileMode{"proxy-ca.pem": 0o644, "git.conf": 0o600, "git-credential": 0o700, "gh": 0o755}, modes)
}

func TestNoGHNoWrapper(t *testing.T) {
	cfg := goodConfig(t, "/home/dev")
	cfg.GHPath = ""
	files, err := cfg.Render()
	require.NoError(t, err)
	assert.Len(t, files, 3)
}

func TestRenderedFilesNeverHoldTheToken(t *testing.T) {
	needSh(t)
	home := t.TempDir()
	require.NoError(t, applyForTest(t, goodConfig(t, home)))
	const tok = "tok-SECRET.value_1"
	require.NoError(t, setTokenForTest(home, strings.NewReader(tok+"\n")))
	require.NoError(t, filepath.WalkDir(home, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		if filepath.Base(p) != "token" {
			assert.NotContains(t, string(b), tok, p)
		}
		return nil
	}))
	fi, err := os.Stat(filepath.Join(home, ".config/keylatch/token"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
}

func TestHostileInputsAreRejected(t *testing.T) {
	bad := []string{
		"", "-acme", "acme-", "ac--me", "ac me", "acme\n[core]", "acme\"]\n[x", "acme/evil", "a.b", "acme;rm", "$(id)", "`id`",
		"acme\r", "../x", "acme%0a", "ünï", strings.Repeat("a", 40), "acme'", "acme\\",
	}
	for _, o := range bad {
		t.Run("owner "+o, func(t *testing.T) {
			cfg := goodConfig(t, "/home/dev")
			cfg.Owners = []string{o}
			cfg.Repositories = nil
			_, err := cfg.Render()
			assert.Error(t, err)
		})
	}
	badRepos := []string{
		"acme", "acme/", "/widgets", "acme/..", "acme/.", "acme/a/b", "acme/a b", "acme/a\n[core]", "acme/a\"", "acme/$(id)",
		"acme/a;b", "acme/a'b", "other/widgets", "acme/" + strings.Repeat("a", 101), "acme/a\\b", "acme/a#b",
	}
	for _, r := range badRepos {
		t.Run("repo "+r, func(t *testing.T) {
			cfg := goodConfig(t, "/home/dev")
			cfg.Repositories = []string{r}
			_, err := cfg.Render()
			assert.Error(t, err)
		})
	}
	badListeners := []string{
		"", "0.0.0.0:7879", "10.0.2.2:7879", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:99999", "localhost:7879", "[::]:7879",
		"127.0.0.1:7879@evil.test", "127.0.0.1:7879\n", "[fe80::1%eth0]:7879", "127.0.0.1:78 79", "example.com:7879", "127.0.0.1:7879/x",
	}
	for _, l := range badListeners {
		t.Run("listener "+l, func(t *testing.T) {
			cfg := goodConfig(t, "/home/dev")
			cfg.Listener = l
			_, err := cfg.Render()
			assert.Error(t, err)
		})
	}
	badPaths := []string{
		"", "relative/dir", "/", "/home/a b", "/home/a'b", "/home/a\"b", "/home/a\nb", "/home/a;b", "/home/$HOME", "/home/`x`",
		"/home/../etc", "/home//x", "/home/x/", "/home/a\\b", "/home/a#b", "/home/%x", "/home/ü",
	}
	for _, p := range badPaths {
		t.Run("home "+p, func(t *testing.T) {
			cfg := goodConfig(t, p)
			_, err := cfg.Render()
			assert.Error(t, err)
		})
		t.Run("gh "+p, func(t *testing.T) {
			cfg := goodConfig(t, "/home/dev")
			cfg.GHPath = p
			if p == "" {
				return
			}
			_, err := cfg.Render()
			assert.Error(t, err)
		})
	}
	t.Run("gh is the wrapper", func(t *testing.T) {
		cfg := goodConfig(t, "/home/dev")
		cfg.GHPath = "/home/dev/.local/bin/gh"
		_, err := cfg.Render()
		assert.Error(t, err)
	})
	t.Run("duplicate owner", func(t *testing.T) {
		cfg := goodConfig(t, "/home/dev")
		cfg.Owners = []string{"acme", "ACME"}
		_, err := cfg.Render()
		assert.Error(t, err)
	})
	t.Run("no owners", func(t *testing.T) {
		cfg := goodConfig(t, "/home/dev")
		cfg.Owners = nil
		_, err := cfg.Render()
		assert.Error(t, err)
	})
}

func TestBadCertificatesAreRejected(t *testing.T) {
	good := testCA(t, true)
	for name, in := range map[string][]byte{
		"empty":         nil,
		"garbage":       []byte("hello"),
		"not a CA":      testCA(t, false),
		"trailing text": append(append([]byte{}, good...), []byte("[core]\n\tsshCommand = evil\n")...),
		"key block":     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}),
		"header":        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"a": "b"}, Bytes: []byte("x")}),
		"bad der":       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}),
		"too large":     bytes.Repeat([]byte("A"), maxCABytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := goodConfig(t, "/home/dev")
			cfg.CAPEM = in
			_, err := cfg.Render()
			assert.Error(t, err)
		})
	}
}

func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			out[rel] = "dir"
			return nil
		}
		b, err := os.ReadFile(p)
		out[rel] = string(b)
		return err
	}))
	return out
}

func needSh(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the guest files are for Linux and macOS")
	}
}

func gitBin(t *testing.T) string {
	t.Helper()
	needSh(t)
	p, err := exec.LookPath("git")
	if err != nil {
		if os.Getenv("KEYLATCH_REQUIRE_REAL_CLIENTS") != "" {
			t.Fatalf("git is required: %v", err)
		}
		t.Skip("git is not installed")
	}
	return p
}

func gitOut(t *testing.T, home string, args ...string) string {
	t.Helper()
	cmd := exec.Command(gitBin(t), args...)
	cmd.Dir = home
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return string(out)
}

func TestGitReadsOnlyGitHubAndTheOwners(t *testing.T) {
	needSh(t)
	home := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\tname = Dev\n"), 0o644))
	require.NoError(t, applyForTest(t, goodConfig(t, home)))

	proxyFor := func(u string) string {
		cmd := exec.Command(gitBin(t), "config", "--get-urlmatch", "http.proxy", u)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1"}
		b, _ := cmd.Output()
		return strings.TrimSpace(string(b))
	}
	assert.Equal(t, "http://acme@127.0.0.1:7879", proxyFor("https://github.com/acme/widgets.git"))
	assert.Equal(t, "http://Globex-Co@127.0.0.1:7879", proxyFor("https://github.com/Globex-Co/x.git"))
	for _, u := range []string{
		"https://github.com/other/x.git", "https://gitlab.com/acme/x.git", "https://example.com/acme/x.git",
		"https://github.com.evil.test/acme/x.git", "https://evil.test/github.com/acme/x.git", "https://api.github.com/repos/acme/x",
		"http://github.com/acme/x.git", "https://github.com/acmeevil/x.git",
	} {
		assert.Empty(t, proxyFor(u), u)
	}

	gitOut(t, home, "init", "-q")
	assert.Equal(t, "https://github.com/acme/widgets.git\n", gitOut(t, home, "ls-remote", "--get-url", "git@github.com:acme/widgets.git"))
	assert.Equal(t, "https://github.com/acme/widgets.git\n", gitOut(t, home, "ls-remote", "--get-url", "ssh://git@github.com/acme/widgets.git"))
	for _, u := range []string{"git@github.com:other/x.git", "git@gitlab.com:acme/x.git", "ssh://git@evil.test/acme/x.git", "git@github.com:acmeevil/x.git"} {
		assert.Equal(t, u+"\n", gitOut(t, home, "ls-remote", "--get-url", u), "not rewritten: "+u)
	}
	assert.Equal(t, "Dev", strings.TrimSpace(gitOut(t, home, "config", "user.name")))
}

func TestCredentialHelperReadsTheFileAtCallTime(t *testing.T) {
	needSh(t)
	home := t.TempDir()
	require.NoError(t, applyForTest(t, goodConfig(t, home)))
	helper := filepath.Join(home, ".config/keylatch/git-credential")
	call := func(arg string) (string, error) {
		cmd := exec.Command(helper, arg)
		cmd.Stdin = strings.NewReader("protocol=http\nhost=127.0.0.1:7879\nusername=acme\n\n")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	_, err := call("get")
	assert.Error(t, err, "no token yet")
	require.NoError(t, setTokenForTest(home, strings.NewReader("first-1")))
	out, err := call("get")
	require.NoError(t, err)
	assert.Equal(t, "password=first-1\n", out)
	require.NoError(t, setTokenForTest(home, strings.NewReader("second-2")))
	out, _ = call("get")
	assert.Equal(t, "password=second-2\n", out)
	for _, a := range []string{"store", "erase"} {
		out, err = call(a)
		assert.NoError(t, err)
		assert.Empty(t, out)
	}
	// A token file that was tampered with is not passed on.
	require.NoError(t, os.WriteFile(filepath.Join(home, ".config/keylatch/token"), []byte("a b\n"), 0o600))
	out, err = call("get")
	assert.Error(t, err)
	assert.NotContains(t, out, "password=")
}

// The wrapper is run against a fake gh that prints what it received.
func TestGHWrapperChoosesTheOwner(t *testing.T) {
	needSh(t)
	git := gitBin(t)
	home := t.TempDir()
	fakeGH := filepath.Join(t.TempDir(), "gh")
	require.NoError(t, os.WriteFile(fakeGH, []byte("#!/bin/sh\nprintf 'proxy=%s\\nhost=%s\\ntoken=%s\\nca=%s\\nno=%s\\nargs=' \"$HTTPS_PROXY\" \"$GH_HOST\" \"$GH_TOKEN\" \"$SSL_CERT_FILE\" \"${NO_PROXY-unset}\"\nprintf '[%s]' \"$@\"\necho\n"), 0o755))
	cfg := goodConfig(t, home)
	cfg.GHPath = fakeGH
	require.NoError(t, applyForTest(t, cfg))
	require.NoError(t, setTokenForTest(home, strings.NewReader("tok-1")))
	wrapper := filepath.Join(home, ".local/bin/gh")

	repo := filepath.Join(t.TempDir(), "r")
	require.NoError(t, os.MkdirAll(repo, 0o755))
	setOrigin := func(u string) {
		for _, a := range [][]string{{"init", "-q"}, {"remote", "remove", "origin"}, {"remote", "add", "origin", u}} {
			cmd := exec.Command(git, append([]string{"-C", repo}, a...)...)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}
			_ = cmd.Run()
		}
	}
	run := func(env []string, dir string, args ...string) (string, error) {
		cmd := exec.Command(wrapper, args...)
		cmd.Dir = dir
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GITHUB_TOKEN=real", "NO_PROXY=github.com", "HTTPS_PROXY=http://evil.test:1"}, env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	elsewhere := t.TempDir()
	cases := []struct {
		name   string
		env    []string
		dir    string
		origin string
		args   []string
		owner  string // empty: expect refusal
	}{
		{name: "short flag", args: []string{"pr", "list", "-R", "acme/widgets"}, owner: "acme"},
		{name: "joined short flag", args: []string{"pr", "list", "-Racme/widgets"}, owner: "acme"},
		{name: "long flag", args: []string{"pr", "list", "--repo", "globex-co/gadgets.v2"}, owner: "Globex-Co"},
		{name: "long flag equals", args: []string{"pr", "list", "--repo=GLOBEX-CO/x"}, owner: "Globex-Co"},
		{name: "full url", args: []string{"pr", "list", "-R", "https://github.com/acme/widgets"}, owner: "acme"},
		{name: "env", env: []string{"GH_REPO=globex-co/gadgets.v2"}, args: []string{"pr", "list"}, owner: "Globex-Co"},
		{name: "flag beats env", env: []string{"GH_REPO=globex-co/x"}, args: []string{"pr", "list", "-R", "acme/widgets"}, owner: "acme"},
		{name: "api path", args: []string{"api", "repos/globex-co/gadgets.v2/pulls"}, owner: "Globex-Co"},
		{name: "api path with slash", args: []string{"api", "-X", "GET", "/repos/acme/widgets"}, owner: "acme"},
		{name: "repo clone", args: []string{"repo", "clone", "acme/widgets"}, owner: "acme"},
		{name: "https origin", dir: repo, origin: "https://github.com/globex-co/gadgets.git", args: []string{"pr", "list"}, owner: "Globex-Co"},
		{name: "scp origin", dir: repo, origin: "git@github.com:acme/widgets.git", args: []string{"pr", "list"}, owner: "acme"},
		{name: "ssh origin", dir: repo, origin: "ssh://git@github.com/acme/widgets.git", args: []string{"pr", "list"}, owner: "acme"},
		{name: "unlisted owner", args: []string{"pr", "list", "-R", "other/x"}},
		{name: "unlisted owner from env", env: []string{"GH_REPO=other/x"}, args: []string{"pr", "list"}},
		{name: "unlisted origin", dir: repo, origin: "https://github.com/other/x.git", args: []string{"pr", "list"}},
		{name: "other host origin", dir: repo, origin: "https://gitlab.com/acme/x.git", args: []string{"pr", "list"}},
		{name: "other host flag", args: []string{"pr", "list", "-R", "gitlab.com/acme/x"}},
		{name: "hostile flag", args: []string{"pr", "list", "-R", "acme@evil.test/x"}},
		{name: "no repository and two owners", dir: elsewhere, args: []string{"auth", "status"}},
		{name: "after double dash", args: []string{"pr", "list", "--", "-R", "acme/x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.dir
			if dir == "" {
				dir = elsewhere
			}
			if tc.origin != "" {
				setOrigin(tc.origin)
			}
			out, err := run(tc.env, dir, tc.args...)
			if tc.owner == "" {
				assert.Error(t, err, out)
				assert.NotContains(t, out, "tok-1")
				assert.NotContains(t, out, "proxy=")
				return
			}
			require.NoError(t, err, out)
			assert.Contains(t, out, "proxy=http://"+tc.owner+":tok-1@127.0.0.1:7879\n")
			assert.Contains(t, out, "host=github.com\n")
			assert.Contains(t, out, "token=keylatch-placeholder\n")
			assert.Contains(t, out, "ca="+filepath.Join(home, ".config/keylatch/proxy-ca.pem")+"\n")
			assert.Contains(t, out, "no=unset\n")
			assert.NotContains(t, out, "real")
			for _, a := range tc.args {
				assert.Contains(t, out, "["+a+"]", "arguments pass through unchanged")
			}
			assert.NotContains(t, strings.SplitN(out, "args=", 2)[1], "tok-1", "the token is not in an argument")
		})
	}

	t.Run("one owner needs no repository", func(t *testing.T) {
		home := t.TempDir()
		cfg := goodConfig(t, home)
		cfg.Owners, cfg.Repositories, cfg.GHPath = []string{"acme"}, nil, fakeGH
		require.NoError(t, applyForTest(t, cfg))
		require.NoError(t, setTokenForTest(home, strings.NewReader("tok-1")))
		cmd := exec.Command(filepath.Join(home, ".local/bin/gh"), "auth", "status")
		cmd.Dir = elsewhere
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		assert.Contains(t, string(out), "proxy=http://acme:tok-1@127.0.0.1:7879\n")
	})

	t.Run("no token", func(t *testing.T) {
		require.NoError(t, os.Remove(filepath.Join(home, ".config/keylatch/token")))
		out, err := run(nil, elsewhere, "pr", "list", "-R", "acme/x")
		assert.Error(t, err)
		assert.NotContains(t, out, "proxy=")
	})
}

func TestIPv6Listener(t *testing.T) {
	cfg := goodConfig(t, "/home/dev")
	cfg.Listener = "[::1]:7879"
	files, err := cfg.Render()
	require.NoError(t, err)
	assert.Contains(t, string(files[1].Content), "proxy = http://acme@[::1]:7879\n")
	assert.Contains(t, string(files[1].Content), `[credential "http://[::1]:7879"]`)
}

func TestBadTokenIsRejected(t *testing.T) {
	for _, tok := range []string{"", "a b", "a@b", "a:b", "a/b", "a\nb", "a'b", "$(id)", strings.Repeat("a", 513)} {
		assert.False(t, ValidToken(tok), tok)
	}
	assert.True(t, ValidToken("aB3._~-"))
}

// applyForTest puts the rendered files where the guest install does, without
// ssh, so the clients can be run against them.
func applyForTest(t *testing.T, c Config) error {
	t.Helper()
	files, err := c.Render()
	if err != nil {
		return err
	}
	p, _ := PathsFor(c.Home)
	if err := os.MkdirAll(p.ConfigDir, 0o700); err != nil {
		return err
	}
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(f.Path, f.Content, f.Mode); err != nil {
			return err
		}
		if err := os.Chmod(f.Path, f.Mode); err != nil {
			return err
		}
	}
	cmd := exec.Command(gitBin(t), "config", "--global", "--add", "include.path", p.GitConf)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + c.Home, "GIT_CONFIG_NOSYSTEM=1"}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

func setTokenForTest(home string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	p, err := PathsFor(home)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.ConfigDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(p.Token, []byte(strings.TrimRight(string(b), "\r\n")+"\n"), 0o600)
}
