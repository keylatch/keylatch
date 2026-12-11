package vmtunnel

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseDest(t *testing.T) {
	for in, want := range map[string]Dest{
		"devbox": {Host: "devbox"}, "me@devbox": {User: "me", Host: "devbox"}, "me@10.0.0.5": {User: "me", Host: "10.0.0.5"},
		"dev_user@box.example.com": {User: "dev_user", Host: "box.example.com"},
	} {
		d, err := ParseDest(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, d)
	}
	for _, in := range []string{
		"", "-oProxyCommand=x", "-devbox", "me@-devbox", "-me@devbox", "me@", "@devbox", "me@dev box", "me@dev;id", "me@$(id)",
		"me@dev\nbox", "me@[::1]", "me@devbox:22", "a@b@c", "me@dev/box", "me@dev'box",
	} {
		_, err := ParseDest(in)
		assert.ErrorIs(t, err, ErrDestination, "%q", in)
	}
	d, _ := ParseDest("Me@DevBox")
	assert.Equal(t, "devbox", d.Name())
	assert.True(t, ValidName("devbox") && !ValidName("DevBox") && !ValidName("-x") && !ValidName("a b"))
}

func TestInteractiveArgsKeepTheAgentAndForwardingOff(t *testing.T) {
	d, _ := ParseDest("me@devbox")
	a, err := InteractiveArgs("/usr/bin/ssh", d)
	require.NoError(t, err)
	assert.Equal(t, "/usr/bin/ssh", a[0])
	for _, want := range []string{"-a", "-x", "-T", "-oForwardAgent=no", "-oClearAllForwardings=yes"} {
		assert.Contains(t, a, want)
	}
	assert.NotContains(t, strings.Join(a, " "), "StrictHostKeyChecking", "the person's own host key checking stays")
	assert.Equal(t, []string{"--", "me@devbox", "sh -s"}, a[len(a)-3:], "the destination follows --")
	_, err = InteractiveArgs("/usr/bin/ssh", Dest{Host: "-oProxyCommand=x"})
	assert.Error(t, err)
}

func TestBackgroundConnectionUsesOnlyTheDedicatedKeyAndChecksHostKeys(t *testing.T) {
	l := Link{SSH: "/usr/bin/ssh", Key: "/k/id", KnownHosts: "/k/known", Target: Target{User: "me", Host: "devbox", Port: 2222}}
	for name, args := range map[string][]string{"tunnel": l.TunnelArgs(41000, 47000), "check": l.CheckArgs()} {
		j := " " + strings.Join(args, " ") + " "
		for _, want := range []string{" -F /dev/null ", " -i /k/id ", "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oBatchMode=yes",
			"-oPasswordAuthentication=no", "-oKbdInteractiveAuthentication=no", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=/k/known",
			"-oGlobalKnownHostsFile=/dev/null", "-oForwardAgent=no", " -p 2222 ", " -l me ", " -a ", " -T "} {
			assert.Contains(t, j, want, name)
		}
		assert.NotContains(t, j, "StrictHostKeyChecking=no")
		assert.Equal(t, []string{"--", "devbox"}, args[len(args)-2:], name)
	}
	t1 := strings.Join(l.TunnelArgs(41000, 47000), " ")
	assert.Contains(t, t1, " -N ")
	assert.Contains(t, t1, "-R 127.0.0.1:41000:127.0.0.1:47000")
	assert.Contains(t, t1, "-oExitOnForwardFailure=yes")
	c := strings.Join(l.CheckArgs(), " ")
	assert.Contains(t, c, "-oClearAllForwardings=yes")
	assert.NotContains(t, c, " -R ")
}

func TestAuthorizedLineRestrictsTheKey(t *testing.T) {
	_, pub, err := NewKey("c")
	require.NoError(t, err)
	line, err := AuthorizedLine(pub, "devbox", 41000, "/home/me/.config/keylatch/vm-check")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(line, `restrict,port-forwarding,permitlisten="127.0.0.1:41000",permitopen="keylatch.invalid:1",command="/home/me/.config/keylatch/vm-check" ssh-ed25519 `), line)
	assert.True(t, strings.HasSuffix(line, " keylatch-vm-devbox"))
	for _, bad := range []string{"", "ssh-ed25519", "ssh-dss AAAA", "ssh-ed25519 AA\"A"} {
		_, err := AuthorizedLine(bad, "devbox", 41000, "/x")
		assert.Error(t, err, bad)
	}
	for _, p := range []string{"", "relative", `/a"b`, "/a b", "/a;b"} {
		_, err := AuthorizedLine(pub, "devbox", 41000, p)
		assert.Error(t, err, p)
	}
	extra, err := AuthorizedLine("ssh-ed25519 AAAA comment\ncommand=x", "devbox", 41000, "/x")
	require.NoError(t, err)
	assert.NotContains(t, extra, "command=x", "only the key itself is used")
	assert.NotContains(t, extra, "\n")
	_, err = AuthorizedLine(pub, "devbox", 0, "/x")
	assert.Error(t, err)
}

func TestKnownHostsFormat(t *testing.T) {
	k, err := KnownHosts(Target{Host: "devbox", Port: 22}, []string{"ssh-ed25519 AAAA"})
	require.NoError(t, err)
	assert.Equal(t, "devbox ssh-ed25519 AAAA\n", k)
	k, _ = KnownHosts(Target{Host: "devbox", Port: 2222}, []string{"ssh-ed25519 AAAA"})
	assert.Equal(t, "[devbox]:2222 ssh-ed25519 AAAA\n", k)
	_, err = KnownHosts(Target{Host: "d", Port: 22}, nil)
	assert.Error(t, err)
	_, err = KnownHosts(Target{Host: "d", Port: 22}, []string{"* ssh-ed25519 AAAA"})
	assert.Error(t, err)
}

type fakeRunner struct {
	out  []byte
	exit int
	argv [][]string
}

func (f *fakeRunner) Run(_ context.Context, argv []string, _ io.Reader) (Result, error) {
	f.argv = append(f.argv, argv)
	return Result{Stdout: f.out, Exit: f.exit}, nil
}

func TestResolve(t *testing.T) {
	d, _ := ParseDest("me@devbox")
	r := &fakeRunner{out: []byte("user me\nhostname 10.0.0.5\nport 2200\nidentityfile ~/.ssh/id\n")}
	got, err := Resolve(context.Background(), r, "/usr/bin/ssh", d)
	require.NoError(t, err)
	assert.Equal(t, Target{User: "me", Host: "10.0.0.5", Port: 2200}, got)
	assert.Equal(t, []string{"/usr/bin/ssh", "-G", "--", "me@devbox"}, r.argv[0])

	for out, want := range map[string]error{
		"user me\nhostname h\nport 22\nproxyjump bastion\n":           ErrJumpHost,
		"user me\nhostname h\nport 22\nproxycommand nc %h %p\n":       ErrJumpHost,
		"user me\nhostname h\nport 22\nstricthostkeychecking false\n": ErrNoHostChecks,
		"user me\nhostname h\nport 99999\n":                           ErrResolve,
		"user me\nhostname -oProxyCommand=x\nport 22\n":               ErrResolve,
		"user me;id\nhostname h\nport 22\n":                           ErrResolve,
	} {
		_, err := Resolve(context.Background(), &fakeRunner{out: []byte(out)}, "/usr/bin/ssh", d)
		assert.ErrorIs(t, err, want, out)
	}
	ok, err := Resolve(context.Background(), &fakeRunner{out: []byte("user me\nhostname h\nport 22\nproxyjump none\nstricthostkeychecking ask\n")}, "/usr/bin/ssh", d)
	require.NoError(t, err)
	assert.Equal(t, "h", ok.Host)
	_, err = Resolve(context.Background(), &fakeRunner{exit: 255}, "/usr/bin/ssh", d)
	assert.ErrorIs(t, err, ErrResolve)
	_, err = Resolve(context.Background(), r, "/usr/bin/ssh", Dest{Host: "-x"})
	assert.ErrorIs(t, err, ErrDestination)
}

func TestKeysAreCreatedOnceAndPrivate(t *testing.T) {
	needModes(t)
	p := filepath.Join(t.TempDir(), "vm", "devbox", "id_ed25519")
	pub1, err := LoadOrCreateKey(p, KeyTag("devbox"))
	require.NoError(t, err)
	pub2, err := LoadOrCreateKey(p, KeyTag("devbox"))
	require.NoError(t, err)
	assert.Equal(t, pub1, pub2)
	fi, _ := os.Stat(p)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	di, _ := os.Stat(filepath.Dir(p))
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm())
	if kg, err := exec.LookPath("ssh-keygen"); err == nil {
		out, err := exec.Command(kg, "-y", "-f", p).Output()
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(strings.TrimSpace(string(out)), strings.Fields(pub1)[0]+" "+strings.Fields(pub1)[1]))
	}
	require.NoError(t, os.WriteFile(p, []byte("junk"), 0o600))
	_, err = LoadOrCreateKey(p, "x")
	assert.Error(t, err)
}

func TestStore(t *testing.T) {
	needModes(t)
	s := Store{Dir: filepath.Join(t.TempDir(), "keylatch")}
	_, ok, err := s.Get("devbox")
	require.NoError(t, err)
	assert.False(t, ok)
	g := Guest{Name: "devbox", Destination: "me@devbox", User: "me", Host: "devbox", SSHPort: 22, Home: "/home/me", HostPort: 47000, GuestPort: 41000, Repositories: []string{"acme/a", "globex/b", "acme/c"}}
	require.NoError(t, s.Put(g))
	g.Repositories = []string{"acme/a"}
	require.NoError(t, s.Put(g))
	require.NoError(t, s.Put(Guest{Name: "alpha", SSHPort: 22, HostPort: 1, GuestPort: 1}))
	got, ok, err := s.Get("devbox")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, g, got)
	all, _ := s.All()
	assert.Equal(t, []string{"alpha", "devbox"}, []string{all[0].Name, all[1].Name})
	fi, _ := os.Stat(s.Path())
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	assert.Equal(t, []string{"acme", "globex"}, Guest{Repositories: []string{"acme/a", "globex/b", "acme/c"}}.Owners())
	b, _ := os.ReadFile(s.Path())
	assert.NotContains(t, strings.ToLower(string(b)), "token")

	for _, bad := range []string{"{", `{"version":2,"guests":[]}`, `{"version":1,"guests":[],"extra":1}`, `{"version":1,"guests":[{"name":"../x","ssh_port":1,"host_port":1,"guest_port":1}]}`} {
		require.NoError(t, os.WriteFile(s.Path(), []byte(bad), 0o600))
		_, _, err := s.Get("devbox")
		assert.Error(t, err, bad)
	}
}

func TestSystemdUnit(t *testing.T) {
	needModes(t)
	var calls []string
	m := Systemd{Dir: filepath.Join(t.TempDir(), "user"), Ctl: func(a ...string) ([]byte, error) {
		calls = append(calls, strings.Join(a, " "))
		return []byte("active\n"), nil
	}}
	l := Link{SSH: "/usr/bin/ssh", Key: "/k/id", KnownHosts: "/k/known", Target: Target{User: "me", Host: "devbox", Port: 22}}
	require.NoError(t, m.Install(Service{Name: "devbox", Argv: l.TunnelArgs(41000, 47000)}))
	assert.Equal(t, []string{"daemon-reload", "enable keylatch-vm-devbox.service", "restart keylatch-vm-devbox.service"}, calls)
	b, err := os.ReadFile(filepath.Join(m.Dir, "keylatch-vm-devbox.service"))
	require.NoError(t, err)
	assert.Contains(t, string(b), "ExecStart=/usr/bin/ssh -T -a -x -F /dev/null -i /k/id ")
	assert.Contains(t, string(b), "Restart=always")
	active, _ := m.Active("devbox")
	assert.True(t, active)
	m.Ctl = func(...string) ([]byte, error) { return []byte("inactive\n"), io.EOF }
	active, _ = m.Active("devbox")
	assert.False(t, active)

	for _, bad := range []string{"has space", "a%h", "a$b", `a"b`, "a'b", `a\b`, "a;b", "a\nb", ""} {
		_, err := Service{Name: "devbox", Argv: []string{"/usr/bin/ssh", bad}}.Unit()
		assert.Error(t, err, bad)
	}
	_, err = Service{Name: "devbox", Argv: []string{"ssh"}}.Unit()
	assert.Error(t, err, "the program must be an absolute path")
}

func TestLaunchdAgent(t *testing.T) {
	needModes(t)
	var calls []string
	m := Launchd{Dir: filepath.Join(t.TempDir(), "LaunchAgents"), Logs: "/Users/me/Library/Logs", Ctl: func(a ...string) ([]byte, error) {
		calls = append(calls, strings.Join(a, " "))
		return []byte(`{ "PID" = 123; }`), nil
	}}
	require.NoError(t, m.Install(Service{Name: "devbox", Argv: []string{"/usr/bin/ssh", "-N", "devbox"}}))
	file := filepath.Join(m.Dir, "io.keylatch.vm.devbox.plist")
	assert.Equal(t, []string{"list io.keylatch.vm.devbox", "unload " + file, "load -w " + file}, calls)
	b, _ := os.ReadFile(file)
	assert.Contains(t, string(b), "<string>-N</string>")
	assert.Contains(t, string(b), "<key>KeepAlive</key><true/>")
	active, _ := m.Active("devbox")
	assert.True(t, active)
	m.Ctl = func(...string) ([]byte, error) { return []byte(`{ "LastExitStatus" = 0; }`), nil }
	active, _ = m.Active("devbox")
	assert.False(t, active, "loaded but not running")
}

func TestExecRunner(t *testing.T) {
	r := ExecRunner{}
	res, err := r.Run(context.Background(), []string{"sh", "-c", "cat; exit 3"}, strings.NewReader("hello"))
	require.NoError(t, err)
	assert.Equal(t, 3, res.Exit)
	assert.Equal(t, "hello", string(res.Stdout))
	res, err = r.Run(context.Background(), []string{"sh", "-c", "head -c 200000 /dev/zero"}, nil)
	require.NoError(t, err)
	assert.Len(t, res.Stdout, maxOutput)
	_, err = r.Run(context.Background(), []string{"/nonexistent/ssh"}, nil)
	assert.Error(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.Run(ctx, []string{"sh", "-c", "sleep 5"}, nil)
	assert.Error(t, err)
}
