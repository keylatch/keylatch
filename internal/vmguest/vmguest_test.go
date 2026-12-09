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

	block, err := IncludeBlock("/home/dev")
	require.NoError(t, err)
	want, err := os.ReadFile(filepath.Join("testdata", "include_block.golden"))
	if *update {
		require.NoError(t, os.WriteFile(filepath.Join("testdata", "include_block.golden"), []byte(block), 0o644))
		want = []byte(block)
	} else {
		require.NoError(t, err)
	}
	assert.Equal(t, string(want), block)
}

func TestNoGHNoWrapper(t *testing.T) {
	cfg := goodConfig(t, "/home/dev")
	cfg.GHPath = ""
	files, err := cfg.Render()
	require.NoError(t, err)
	assert.Len(t, files, 3)
}

func TestRenderedFilesNeverHoldTheToken(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, Apply(goodConfig(t, home)))
	const tok = "tok-SECRET.value_1"
	require.NoError(t, SetToken(home, strings.NewReader(tok+"\n")))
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
			assert.Error(t, SetToken(p, strings.NewReader("x")))
			assert.Error(t, Remove(p))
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

func TestBadTokenIsRejected(t *testing.T) {
	home := t.TempDir()
	for _, tok := range []string{"", "a b", "a@b", "a:b", "a/b", "a\nb", "a'b", "$(id)", strings.Repeat("a", 513)} {
		assert.Error(t, SetToken(home, strings.NewReader(tok)), tok)
	}
	_, err := os.Stat(filepath.Join(home, ".config"))
	assert.True(t, os.IsNotExist(err), "a rejected token creates nothing")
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

func TestApplyKeepsExistingGitSettingsAndUndoRestoresThem(t *testing.T) {
	for name, orig := range map[string]string{
		"plain":       "[user]\n\tname = Dev\n[http]\n\tproxy = http://corp.example:3128\n",
		"no newline":  "[user]\n\tname = Dev",
		"crlf":        "[user]\r\n\tname = Dev\r\n",
		"empty":       "",
		"missing":     "\x00",
		"other hosts": "[http \"https://gitlab.com/\"]\n\tproxy = http://gl.example\n[url \"git@gitlab.com:\"]\n\tinsteadOf = https://gitlab.com/\n",
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			gc := filepath.Join(home, ".gitconfig")
			if orig != "\x00" {
				require.NoError(t, os.WriteFile(gc, []byte(orig), 0o640))
			}
			cfg := goodConfig(t, home)
			require.NoError(t, Apply(cfg))
			got, err := os.ReadFile(gc)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(string(got), strings.TrimRight(orig, "\x00")), "existing text kept first")
			assert.Equal(t, 1, strings.Count(string(got), beginLine))
			if orig != "\x00" {
				fi, _ := os.Stat(gc)
				assert.Equal(t, os.FileMode(0o640), fi.Mode().Perm(), "mode kept")
			}

			// Applying again changes nothing.
			before := tree(t, home)
			require.NoError(t, Apply(cfg))
			assert.Equal(t, before, tree(t, home))

			require.NoError(t, SetToken(home, strings.NewReader("abc")))
			require.NoError(t, Remove(home))
			require.NoError(t, Remove(home), "undo twice is fine")
			after := tree(t, home)
			if orig == "\x00" || orig == "" {
				assert.Empty(t, after)
			} else {
				want := orig
				if !strings.HasSuffix(want, "\n") {
					want += "\n"
				}
				assert.Equal(t, map[string]string{".gitconfig": want}, after)
			}
		})
	}
}

func TestUndoLeavesOtherFilesAndForeignWrapper(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".local/bin"), 0o755))
	foreign := filepath.Join(home, ".local/bin/gh")
	require.NoError(t, os.WriteFile(foreign, []byte("#!/bin/sh\necho mine\n"), 0o755))
	assert.ErrorContains(t, Apply(goodConfig(t, home)), "not managed by keylatch")
	require.NoError(t, Remove(home))
	b, err := os.ReadFile(foreign)
	require.NoError(t, err)
	assert.Equal(t, "#!/bin/sh\necho mine\n", string(b))

	require.NoError(t, os.Remove(foreign))
	require.NoError(t, Apply(goodConfig(t, home)))
	extra := filepath.Join(home, ".config/keylatch/guests.json")
	require.NoError(t, os.WriteFile(extra, []byte("{}"), 0o600))
	require.NoError(t, Remove(home))
	assert.Equal(t, map[string]string{".config": "dir", ".config/keylatch": "dir", ".config/keylatch/guests.json": "{}"}, tree(t, home))
}

func TestApplyRemovesWrapperWhenGHDisappears(t *testing.T) {
	home := t.TempDir()
	cfg := goodConfig(t, home)
	require.NoError(t, Apply(cfg))
	assert.FileExists(t, filepath.Join(home, ".local/bin/gh"))
	cfg.GHPath = ""
	require.NoError(t, Apply(cfg))
	assert.NoFileExists(t, filepath.Join(home, ".local/bin/gh"))
}

func TestUnterminatedBlockIsNotGuessed(t *testing.T) {
	home := t.TempDir()
	gc := filepath.Join(home, ".gitconfig")
	orig := "[user]\n\tname = Dev\n" + beginLine + "\n[core]\n\teditor = vi\n"
	require.NoError(t, os.WriteFile(gc, []byte(orig), 0o644))
	assert.Error(t, Apply(goodConfig(t, home)))
	assert.Error(t, Remove(home))
	b, _ := os.ReadFile(gc)
	assert.Equal(t, orig, string(b))
}

func TestSymlinkedGitConfigAndDirs(t *testing.T) {
	home := t.TempDir()
	dots := t.TempDir()
	target := filepath.Join(dots, "gitconfig")
	require.NoError(t, os.WriteFile(target, []byte("[user]\n\tname = Dev\n"), 0o644))
	require.NoError(t, os.Symlink(target, filepath.Join(home, ".gitconfig")))
	require.NoError(t, Apply(goodConfig(t, home)))
	fi, err := os.Lstat(filepath.Join(home, ".gitconfig"))
	require.NoError(t, err)
	assert.NotZero(t, fi.Mode()&os.ModeSymlink, "the link stays a link")
	b, _ := os.ReadFile(target)
	assert.Contains(t, string(b), beginLine)
	require.NoError(t, Remove(home))
	b, _ = os.ReadFile(target)
	assert.Equal(t, "[user]\n\tname = Dev\n", string(b))

	home2 := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home2, ".config"), 0o755))
	require.NoError(t, os.Symlink(dots, filepath.Join(home2, ".config/keylatch")))
	assert.ErrorContains(t, Apply(goodConfig(t, home2)), "symbolic link")
}

func TestModesOnDisk(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".config/keylatch"), 0o755))
	require.NoError(t, Apply(goodConfig(t, home)))
	require.NoError(t, SetToken(home, strings.NewReader("tok")))
	want := map[string]os.FileMode{
		".config/keylatch": 0o700, ".config/keylatch/proxy-ca.pem": 0o644, ".config/keylatch/git.conf": 0o600,
		".config/keylatch/git-credential": 0o700, ".config/keylatch/token": 0o600, ".local/bin/gh": 0o755, ".gitconfig": 0o644,
	}
	for rel, m := range want {
		fi, err := os.Stat(filepath.Join(home, rel))
		require.NoError(t, err, rel)
		assert.Equal(t, m, fi.Mode().Perm(), rel)
	}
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
	home := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\tname = Dev\n"), 0o644))
	require.NoError(t, Apply(goodConfig(t, home)))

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
	require.NoError(t, Apply(goodConfig(t, home)))
	helper := filepath.Join(home, ".config/keylatch/git-credential")
	call := func(arg string) (string, error) {
		cmd := exec.Command(helper, arg)
		cmd.Stdin = strings.NewReader("protocol=http\nhost=127.0.0.1:7879\nusername=acme\n\n")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	_, err := call("get")
	assert.Error(t, err, "no token yet")
	require.NoError(t, SetToken(home, strings.NewReader("first-1")))
	out, err := call("get")
	require.NoError(t, err)
	assert.Equal(t, "password=first-1\n", out)
	require.NoError(t, SetToken(home, strings.NewReader("second-2")))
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
	require.NoError(t, Apply(cfg))
	require.NoError(t, SetToken(home, strings.NewReader("tok-1")))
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
		require.NoError(t, Apply(cfg))
		require.NoError(t, SetToken(home, strings.NewReader("tok-1")))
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
