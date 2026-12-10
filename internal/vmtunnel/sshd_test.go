package vmtunnel

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sshdRig is a throwaway sshd of the current user on a loopback port, with
// its own host key and authorized_keys, and a temporary home for the guest
// files. It never reads or writes the real ~/.ssh.
type sshdRig struct {
	link       Link
	home       string
	sshdPort   int
	authorized string
	hostPub    string
	// loginKey is a key without restrictions, standing for the person's own.
	loginKey string
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func newSSHDRig(t *testing.T, guestPort int) *sshdRig {
	t.Helper()
	needUnix(t)
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		if _, serr := os.Stat("/usr/sbin/sshd"); serr != nil {
			t.Skip("sshd is not installed")
		}
		sshd = "/usr/sbin/sshd"
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	u, err := user.Current()
	require.NoError(t, err)
	dir := t.TempDir()
	home := filepath.Join(dir, "guest-home")
	require.NoError(t, os.MkdirAll(home, 0o700))
	hostKey := filepath.Join(dir, "host_ed25519")
	out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput()
	require.NoError(t, err, string(out))
	pubBytes, err := os.ReadFile(hostKey + ".pub")
	require.NoError(t, err)
	f := strings.Fields(string(pubBytes))
	r := &sshdRig{home: home, sshdPort: freePort(t), hostPub: f[0] + " " + f[1], authorized: filepath.Join(dir, "authorized_keys")}

	cfg := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
AuthorizedKeysFile %s
PidFile %s
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
LogLevel ERROR
SetEnv HOME=%s
`, r.sshdPort, hostKey, r.authorized, filepath.Join(dir, "sshd.pid"), home)
	cfgPath := filepath.Join(dir, "sshd_config")
	require.NoError(t, os.WriteFile(cfgPath, []byte(cfg), 0o600))
	if out, err := exec.Command(sshd, "-t", "-f", cfgPath).CombinedOutput(); err != nil {
		t.Skipf("sshd cannot run here: %s", strings.TrimSpace(string(out)))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, sshd, "-D", "-e", "-f", cfgPath)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	up := false
	for range 50 {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", r.sshdPort), time.Second); err == nil {
			_ = c.Close()
			up = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !up {
		t.Skip("sshd did not start here")
	}

	// The guest files, as the install puts them, and the dedicated key.
	cfgG := guestConfig(t, home)
	cfgG.Listener = fmt.Sprintf("127.0.0.1:%d", guestPort)
	check, err := CheckScript(cfgG)
	require.NoError(t, err)
	install, err := InstallScript(cfgG, check)
	require.NoError(t, err)
	if o, code := runSh(t, home, install, ""); code != 0 {
		t.Fatalf("install: %s", o)
	}
	keyPath := filepath.Join(dir, "id_ed25519")
	pub, err := LoadOrCreateKey(keyPath, KeyTag("devbox"))
	require.NoError(t, err)
	checkPath, _ := CheckScriptPath(home)
	line, err := AuthorizedLine(pub, "devbox", guestPort, checkPath)
	require.NoError(t, err)
	r.loginKey = filepath.Join(dir, "login_ed25519")
	loginPub, err := LoadOrCreateKey(r.loginKey, "login")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(r.authorized, []byte(line+"\n"+loginPub+"\n"), 0o600))

	target := Target{User: u.Username, Host: "127.0.0.1", Port: r.sshdPort}
	known, err := KnownHosts(target, []string{r.hostPub})
	require.NoError(t, err)
	knownPath := filepath.Join(dir, "known_hosts")
	require.NoError(t, os.WriteFile(knownPath, []byte(known), 0o600))
	r.link = Link{SSH: sshBin, Key: keyPath, KnownHosts: knownPath, Target: target}
	return r
}

func TestDedicatedKeyRunsTheCheckAndNothingElse(t *testing.T) {
	r := newSSHDRig(t, freePort(t))
	run := func(extra ...string) Result {
		res, err := ExecRunner{}.Run(context.Background(), append(r.link.CheckArgs(), extra...), nil)
		require.NoError(t, err)
		return res
	}
	res := run()
	require.Equal(t, 0, res.Exit, string(res.Stdout))
	c := ParseCheck(res.Stdout)
	assert.True(t, c.Ran && c.Git && c.Files && !c.TokenFile, string(res.Stdout))
	assert.False(t, c.Reach, "no tunnel is up")

	// Whatever the client asks to run, the forced script runs instead.
	res = run("id")
	assert.NotContains(t, string(res.Stdout), "uid=")
	assert.True(t, ParseCheck(res.Stdout).Ran)
	res = run("echo", "shell")
	assert.NotContains(t, string(res.Stdout), "shell\n")
}

func TestHostKeyChangeAndWrongKeyAreRefused(t *testing.T) {
	r := newSSHDRig(t, freePort(t))
	exit := func() int {
		res, err := ExecRunner{}.Run(context.Background(), r.link.CheckArgs(), nil)
		require.NoError(t, err)
		return res.Exit
	}
	require.Equal(t, 0, exit())

	good, _ := os.ReadFile(r.link.KnownHosts)
	k, err := KnownHosts(r.link.Target, []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKb1DqBoQc0hZJSDLRjQ3C3ZB"})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(r.link.KnownHosts, []byte(k), 0o600))
	assert.Equal(t, 255, exit(), "a changed host key is not accepted")
	require.NoError(t, os.WriteFile(r.link.KnownHosts, good, 0o600))
	require.Equal(t, 0, exit())

	require.NoError(t, os.WriteFile(r.authorized, nil, 0o600))
	assert.Equal(t, 255, exit(), "a key the VM does not allow")
}

func TestTunnelForwardsOnlyTheOnePort(t *testing.T) {
	guestPort, hostPort := freePort(t), freePort(t)
	r := newSSHDRig(t, guestPort)

	// What stands for the gateway's listener on this computer.
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", hostPort))
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("listener\n"))
			_ = c.Close()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	args := r.link.TunnelArgs(guestPort, hostPort)
	tun := exec.CommandContext(ctx, args[0], args[1:]...)
	require.NoError(t, tun.Start())
	t.Cleanup(func() { cancel(); _ = tun.Wait() })

	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", guestPort), time.Second)
		if err != nil {
			return false
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadString('\n')
		return line == "listener\n"
	}, 10*time.Second, 100*time.Millisecond, "the VM's loopback port reaches the listener")

	// A forward from the VM's side into this computer's network is refused:
	// the key line allows only a destination that cannot exist.
	localPort := freePort(t)
	lArgs := append(r.link.base(), "-N", "-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", localPort, hostPort), "--", r.link.Host)
	lctx, lcancel := context.WithCancel(context.Background())
	lt := exec.CommandContext(lctx, lArgs[0], lArgs[1:]...)
	require.NoError(t, lt.Start())
	t.Cleanup(func() { lcancel(); _ = lt.Wait() })
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), time.Second)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}, 10*time.Second, 100*time.Millisecond, "the client's own listener is up")
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), time.Second)
	require.NoError(t, err)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, _ := bufio.NewReader(c).ReadString('\n')
	_ = c.Close()
	assert.NotEqual(t, "listener\n", line, "the VM must not open a path into this computer")

	// The key may open no other port, so an ssh that insists on one fails.
	other := freePort(t)
	base := r.link.TunnelArgs(other, hostPort)
	res, err := ExecRunner{}.Run(context.Background(), base, nil)
	require.NoError(t, err)
	assert.NotZero(t, res.Exit, "another remote port is refused")
}

// The person's own connection, with the options the install adds, against a
// real sshd: the verbose output names the host key ssh accepted, scripts run
// as sh -s with nothing but their standard input, and what the VM prints on
// standard error reaches the screen only through SafeStderr.
func TestInteractiveConnectionNamesTheAcceptedHostKeyAndRunsScripts(t *testing.T) {
	r := newSSHDRig(t, freePort(t))
	d := Dest{User: r.link.User, Host: "127.0.0.1"}
	args, err := InteractiveArgs(r.link.SSH, d)
	require.NoError(t, err)
	opts := []string{"-F", "/dev/null", "-i", r.loginKey, "-p", fmt.Sprint(r.sshdPort), "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oBatchMode=yes",
		"-oUserKnownHostsFile=" + r.link.KnownHosts, "-oGlobalKnownHostsFile=/dev/null"}
	args = append(append([]string{args[0]}, opts...), args[1:]...)

	run := func(script string) Result {
		res, err := ExecRunner{}.Run(context.Background(), args, strings.NewReader(script))
		require.NoError(t, err)
		return res
	}
	res := run("echo 'keylatch: hello'\necho \"nasty \x1b[31mred\" >&2\necho 'keylatch: from the VM \x1b[2Jcleared' >&2\n")
	assert.Equal(t, Fingerprint(r.hostPub), AcceptedHostKey(res.Stderr), "the key ssh accepted is named: "+string(res.Stderr))
	assert.Equal(t, []string{"keylatch: from the VM [2Jcleared"}, SafeStderr(res.Stderr), "only our own prefix passes, without control characters")

	// The probe's host keys are checked against it.
	probeScript, err := ProbeScript([]int{41001})
	require.NoError(t, err)
	p, err := ParseProbe(run(probeScript).Stdout, []int{41001})
	require.NoError(t, err)
	assert.NotEmpty(t, p.Home)
	assert.Empty(t, AcceptedKeys([]string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKb1DqBoQc0hZJSDLRjQ3C3ZB"}, Fingerprint(r.hostPub)))
	assert.Equal(t, []string{r.hostPub}, AcceptedKeys([]string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKb1DqBoQc0hZJSDLRjQ3C3ZB", r.hostPub}, Fingerprint(r.hostPub)))

	// The install and its removal, over the real connection. The script stops
	// at its own home check if sshd did not give the session the temporary
	// home, so the person's real home is never touched.
	cfg := guestConfig(t, r.home)
	check, _ := CheckScript(cfg)
	install, err := InstallScript(cfg, check)
	require.NoError(t, err)
	if res := run(install); res.Exit == 3 {
		t.Skip("sshd did not give the session the temporary home")
	} else {
		require.Equal(t, 0, res.Exit, string(res.Stdout)+string(res.Stderr))
	}
	assert.FileExists(t, filepath.Join(r.home, ".config/keylatch/vm-check"))
	un, err := UninstallScript(r.home, "devbox")
	require.NoError(t, err)
	require.Equal(t, 0, run(un).Exit)
	assert.NoFileExists(t, filepath.Join(r.home, ".config/keylatch/vm-check"))
	assert.NoFileExists(t, filepath.Join(r.home, ".local/bin/gh"))
}
