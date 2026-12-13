package vmtunnel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func installScript(t *testing.T, home string) string {
	t.Helper()
	cfg := guestConfig(t, home)
	check, err := CheckScript(cfg)
	require.NoError(t, err)
	s, err := InstallScript(cfg, check)
	require.NoError(t, err)
	return s
}

func snap(t *testing.T, root string) map[string]string {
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
		fi, _ := d.Info()
		out[rel] = fi.Mode().String() + " " + string(b)
		return err
	}))
	return out
}

func TestInstallWritesTheFilesWithTheirModes(t *testing.T) {
	needUnix(t)
	home := t.TempDir()
	out, code := runSh(t, home, installScript(t, home), "")
	require.Equal(t, 0, code, out)
	want := map[string]os.FileMode{
		".config/keylatch": 0o700, ".config/keylatch/proxy-ca.pem": 0o644, ".config/keylatch/git.conf": 0o600,
		".config/keylatch/git-credential": 0o700, ".config/keylatch/vm-check": 0o700, ".local/bin/gh": 0o755,
	}
	for rel, m := range want {
		fi, err := os.Stat(filepath.Join(home, rel))
		require.NoError(t, err, rel)
		assert.Equal(t, m, fi.Mode().Perm(), rel)
	}
	b, err := os.ReadFile(filepath.Join(home, ".gitconfig"))
	require.NoError(t, err)
	assert.Contains(t, string(b), filepath.Join(home, ".config/keylatch/git.conf"))
	left, _ := filepath.Glob(filepath.Join(home, ".keylatch-stage-*"))
	assert.Empty(t, left, "no staging folder is left")
}

func TestInstallTwiceChangesNothingAndKeepsGitSettings(t *testing.T) {
	needUnix(t)
	home := t.TempDir()
	orig := "[user]\n\tname = Dev\n[http]\n\tproxy = http://corp.example:3128\n"
	require.NoError(t, os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(orig), 0o644))
	s := installScript(t, home)
	_, code := runSh(t, home, s, "")
	require.Equal(t, 0, code)
	first := snap(t, home)
	assert.True(t, strings.HasPrefix(first[".gitconfig"], "-rw-r--r-- "+orig), "the person's settings come first and keep their mode")
	_, code = runSh(t, home, s, "")
	require.Equal(t, 0, code)
	assert.Equal(t, first, snap(t, home))
}

func TestInstallLooksFirstAndChangesNothingWhenItCannotProceed(t *testing.T) {
	needUnix(t)
	t.Run("a gh of the person's own", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".local/bin"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(home, ".local/bin/gh"), []byte("#!/bin/sh\necho mine\n"), 0o755))
		before := snap(t, home)
		out, code := runSh(t, home, installScript(t, home), "")
		assert.Equal(t, 6, code)
		assert.Contains(t, out, "gh of your own")
		assert.Equal(t, before, snap(t, home), "nothing was written")
	})
	t.Run("a symbolic link in place of a folder", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(home, "elsewhere"), 0o755))
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".config"), 0o755))
		require.NoError(t, os.Symlink(filepath.Join(home, "elsewhere"), filepath.Join(home, ".config/keylatch")))
		out, code := runSh(t, home, installScript(t, home), "")
		assert.Equal(t, 5, code, out)
		assert.Empty(t, snap(t, filepath.Join(home, "elsewhere")))
	})
	t.Run("another home", func(t *testing.T) {
		home := t.TempDir()
		other := t.TempDir()
		_, code := runSh(t, other, installScript(t, home), "")
		assert.Equal(t, 3, code)
		assert.Empty(t, snap(t, other))
		assert.Empty(t, snap(t, home))
	})
}

func TestInstallPutsEverythingBackWhenAStepFails(t *testing.T) {
	needUnix(t)
	home := t.TempDir()
	cfg := guestConfig(t, home)
	check, _ := CheckScript(cfg)
	first, err := InstallScript(cfg, check)
	require.NoError(t, err)
	_, code := runSh(t, home, first, "")
	require.Equal(t, 0, code)

	// A new certificate, and a git that cannot change its settings: the move
	// happens, the last step fails, and the old files must be back.
	before := snap(t, home)
	cfg.CAPEM = testCA(t)
	second, err := InstallScript(cfg, check)
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(home, ".gitconfig")))
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nexit 1\n"), 0o755))
	out, code := runSh(t, home, second, bin)
	assert.Equal(t, 7, code, out)
	assert.Contains(t, out, "earlier state was restored")
	delete(before, ".gitconfig")
	assert.Equal(t, before, snap(t, home))
}

func TestInstallRemovesItsOwnWrapperWhenGHIsGone(t *testing.T) {
	needUnix(t)
	home := t.TempDir()
	cfg := guestConfig(t, home)
	check, _ := CheckScript(cfg)
	s, _ := InstallScript(cfg, check)
	_, code := runSh(t, home, s, "")
	require.Equal(t, 0, code)
	cfg.GHPath = ""
	s, _ = InstallScript(cfg, check)
	_, code = runSh(t, home, s, "")
	require.Equal(t, 0, code)
	assert.NoFileExists(t, filepath.Join(home, ".local/bin/gh"))
	// A gh that is not ours stays.
	require.NoError(t, os.WriteFile(filepath.Join(home, ".local/bin/gh"), []byte("mine"), 0o755))
	_, code = runSh(t, home, s, "")
	require.Equal(t, 0, code)
	assert.FileExists(t, filepath.Join(home, ".local/bin/gh"))
}

func TestTokenScript(t *testing.T) {
	needUnix(t)
	home := t.TempDir()
	s, err := TokenScript(home, "eyJ.abc_def-1~")
	require.NoError(t, err)
	out, code := runSh(t, home, s, "")
	require.Equal(t, 0, code, out)
	fi, err := os.Stat(filepath.Join(home, ".config/keylatch/token"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	b, _ := os.ReadFile(filepath.Join(home, ".config/keylatch/token"))
	assert.Equal(t, "eyJ.abc_def-1~\n", string(b))
	for _, bad := range []string{"", "a b", "a\nb", "a'b", "$(id)", "a;b"} {
		_, err := TokenScript(home, bad)
		assert.Error(t, err, bad)
	}
	_, err = TokenScript("/home/a b", "x")
	assert.Error(t, err)
}

func TestKeyScriptReplacesOnlyItsOwnKey(t *testing.T) {
	needUnix(t)
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	require.NoError(t, os.MkdirAll(ssh, 0o755))
	real := filepath.Join(home, "dotfiles-authorized")
	require.NoError(t, os.WriteFile(real, []byte("ssh-ed25519 AAAAmine me@laptop\nssh-ed25519 AAAAold keylatch-vm-devbox\nssh-ed25519 AAAAother keylatch-vm-devbox2"), 0o600))
	require.NoError(t, os.Symlink(real, filepath.Join(ssh, "authorized_keys")))

	_, pub, err := NewKey("test")
	require.NoError(t, err)
	line, err := AuthorizedLine(pub, "devbox", 41000, filepath.Join(home, ".config/keylatch/vm-check"))
	require.NoError(t, err)
	s, err := KeyScript(home, "devbox", line)
	require.NoError(t, err)
	for range 2 {
		out, code := runSh(t, home, s, "")
		require.Equal(t, 0, code, out)
	}
	b, _ := os.ReadFile(real)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	assert.Equal(t, []string{"ssh-ed25519 AAAAmine me@laptop", "ssh-ed25519 AAAAother keylatch-vm-devbox2", line}, lines)
	fi, _ := os.Lstat(filepath.Join(ssh, "authorized_keys"))
	assert.NotZero(t, fi.Mode()&os.ModeSymlink, "the link is kept")
	d, _ := os.Stat(ssh)
	assert.Equal(t, os.FileMode(0o700), d.Mode().Perm())
	left, _ := filepath.Glob(filepath.Join(ssh, ".keylatch-*"))
	assert.Empty(t, left)
}

func TestProbeScriptReportsTheVM(t *testing.T) {
	needUnix(t)
	home := t.TempDir()
	gh := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(gh, "gh"), []byte("#!/bin/sh\n"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".local/bin"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".local/bin/gh"), []byte("wrapper"), 0o755))
	cands := []int{41001, 41002}
	s, err := ProbeScript(cands)
	require.NoError(t, err)

	out, code := runSh(t, home, s, gh)
	require.Equal(t, 0, code, out)
	p, err := ParseProbe([]byte(out), cands)
	require.NoError(t, err)
	assert.Equal(t, home, p.Home)
	assert.True(t, p.Git)
	assert.Equal(t, filepath.Join(gh, "gh"), p.GH, "the real gh, not our wrapper")
	assert.True(t, p.GHBypassed, "~/.local/bin is not on the path, so the wrapper would be skipped")
	assert.Contains(t, cands, p.FreePort)

	out, _ = runSh(t, home, s, filepath.Join(home, ".local/bin")+":"+gh)
	p, _ = ParseProbe([]byte(out), cands)
	assert.False(t, p.GHBypassed, "~/.local/bin comes first")
}

func TestParsersDropWhatTheyDoNotKnow(t *testing.T) {
	p, err := ParseProbe([]byte("home=/home/dev\ngit=ok\ngh=/x y/gh\nhostkey=ssh-ed25519 AAAA\nhostkey=rm -rf /\nfreeport=22\nfoo=bar\n"), []int{40000})
	require.NoError(t, err)
	assert.Empty(t, p.GH)
	assert.Equal(t, []string{"ssh-ed25519 AAAA"}, p.HostKeys)
	assert.Zero(t, p.FreePort)
	for _, bad := range []string{"", "home=relative\n", "home=/a b\n", "home=/\n"} {
		_, err := ParseProbe([]byte(bad), nil)
		assert.Error(t, err, bad)
	}
	c := ParseCheck([]byte("git=ok\nfiles=ok\nreach=ok\ntoken=no\nrepo=acme/w ok\nrepo=bad name no\nrepo=../x ok\nzzz=ok\n"))
	assert.True(t, c.Ran && c.Git && c.Files && c.Reach && !c.Token && !c.Cert)
	assert.Equal(t, map[string]bool{"acme/w": true}, c.Repos)
	assert.False(t, ParseCheck([]byte("hello\n")).Ran)
}

func TestScriptsRefuseValuesThatWereNotChecked(t *testing.T) {
	cfg := guestConfig(t, "/home/dev")
	cfg.Repositories = []string{"acme/x'; rm -rf ~; '"}
	_, err := CheckScript(cfg)
	assert.Error(t, err)
	_, err = InstallScript(cfg, "")
	assert.Error(t, err)
	_, err = ProbeScript([]int{80})
	assert.Error(t, err)
	_, err = KeyScript("/home/dev", "ok", "line\nsecond")
	assert.Error(t, err)
	_, err = KeyScript("/home/dev", "Bad Name", "line")
	assert.Error(t, err)
}

func TestUninstallPutsTheVMBackAsItWas(t *testing.T) {
	needUnix(t)
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".ssh"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".ssh/authorized_keys"), []byte("ssh-ed25519 AAAAmine me@laptop\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\tname = Dev\n"), 0o644))
	before := snap(t, home)

	_, code := runSh(t, home, installScript(t, home), "")
	require.Equal(t, 0, code)
	_, pub, _ := NewKey("t")
	cp, _ := CheckScriptPath(home)
	line, err := AuthorizedLine(pub, "devbox", 41000, cp)
	require.NoError(t, err)
	ks, err := KeyScript(home, "devbox", line)
	require.NoError(t, err)
	_, code = runSh(t, home, ks, "")
	require.Equal(t, 0, code)
	ts, _ := TokenScript(home, "tok-1")
	_, code = runSh(t, home, ts, "")
	require.Equal(t, 0, code)

	un, err := UninstallScript(home, "devbox")
	require.NoError(t, err)
	for range 2 {
		out, code := runSh(t, home, un, "")
		require.Equal(t, 0, code, out)
	}
	after := snap(t, home)
	assert.NotContains(t, after, ".config/keylatch")
	assert.Equal(t, before[".ssh/authorized_keys"], after[".ssh/authorized_keys"])
	assert.Equal(t, before[".gitconfig"], after[".gitconfig"])
	assert.NoFileExists(t, filepath.Join(home, ".local/bin/gh"))

	// Taking back with another home does nothing.
	_, code = runSh(t, t.TempDir(), un, "")
	assert.Equal(t, 3, code)
}

func TestSafeStderrAndAcceptedHostKey(t *testing.T) {
	in := "Warning: fake from the VM\nkeylatch: ok one\nkeylatch: \x1b[2Jbad\x07 two\n" + "keylatch: " + string(make([]byte, 0)) + "x\n" +
		"debug1: Server host key: ssh-ed25519 SHA256:abc123\nkeylatch: 3\nkeylatch: 4\nkeylatch: 5\nkeylatch: 6\n"
	got := SafeStderr([]byte(in))
	assert.Equal(t, []string{"keylatch: ok one", "keylatch: [2Jbad two", "keylatch: x", "keylatch: 3", "keylatch: 4"}, got)
	assert.Equal(t, "SHA256:abc123", AcceptedHostKey([]byte(in)))
	assert.Empty(t, AcceptedHostKey([]byte("nothing")))
	assert.Empty(t, Fingerprint("junk"))
	long := "keylatch: " + string(make([]byte, 0)) + strings.Repeat("a", 500)
	assert.Len(t, SafeStderr([]byte(long))[0], maxRelayedWidth)
}
