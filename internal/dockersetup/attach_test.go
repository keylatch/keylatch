package dockersetup

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/onboarding"
)

const (
	boxID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	otherID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	canary  = "KEYLATCH_CANARY_PASS"
)

// box is a container as docker inspect shows it.
type box map[string]any

func newBox(id, name string) box {
	return box{
		"Id": id, "Name": "/" + name,
		"State":           map[string]any{"Running": true},
		"Config":          map[string]any{"User": "", "Env": []string{"PATH=/bin"}, "Labels": map[string]string{}},
		"HostConfig":      map[string]any{"Privileged": false, "PidMode": "", "NetworkMode": "default", "CapAdd": nil, "Devices": []any{}},
		"Mounts":          []any{},
		"NetworkSettings": map[string]any{"Networks": map[string]any{"bridge": map[string]any{}}},
	}
}

func (b box) host(k string, v any) box   { b["HostConfig"].(map[string]any)[k] = v; return b }
func (b box) config(k string, v any) box { b["Config"].(map[string]any)[k] = v; return b }
func (b box) mount(name, src, dst string) box {
	typ := "bind"
	if name != "" {
		typ = "volume"
	}
	b["Mounts"] = append(b["Mounts"].([]any), map[string]any{"Type": typ, "Name": name, "Source": src, "Destination": dst})
	return b
}
func (b box) joined(net string) box {
	b["NetworkSettings"].(map[string]any)["Networks"].(map[string]any)[net] = map[string]any{}
	return b
}

// attachWorld is a docker with the given containers, a pass in the volume and
// scripted answers for exec.
type attachWorld struct {
	*fakeDocker
	boxes   []box
	listing string
	// probe is what Keylatch's own request answers; where is what a container says about its home.
	probe, where, pass string
	// exec answers a docker exec, by the script it runs.
	exec func(args []string, stdin []byte) ([]byte, error)
}

func newAttachWorld(t *testing.T, boxes ...box) (*attachWorld, *Attach) {
	t.Helper()
	w := &attachWorld{boxes: boxes, probe: "200", pass: canary + "\n", where: "/home/vscode\n/home/vscode/.bashrc\n"}
	w.fakeDocker = &fakeDocker{on: func(args []string, stdin []byte) ([]byte, error) {
		switch args[0] {
		case "inspect":
			ref := args[len(args)-1]
			for _, b := range w.boxes {
				if b["Name"] == "/"+ref || strings.HasPrefix(b["Id"].(string), ref) {
					return json.Marshal(b)
				}
			}
			return nil, &ExitError{Stderr: "No such container", Err: errors.New("exit 1")}
		case "ps":
			return []byte(w.listing), nil
		case "cp":
			return tarOf(t, path.Base(args[1]), []byte(w.pass)), nil
		case "run":
			return []byte(w.probe), nil
		case "exec":
			if args[len(args)-1] == "" {
				return nil, nil
			}
			if strings.Contains(args[len(args)-1], `printf '%s\n%s\n' "$h" "$p"`) {
				return []byte(w.where), nil
			}
			if w.exec != nil {
				return w.exec(args, stdin)
			}
		}
		return nil, nil
	}}
	st := newStack(t, w.fakeDocker)
	st.subnet = netip.MustParsePrefix("172.30.4.0/24")
	st.vault = Bitwarden
	return w, &Attach{Stack: st, Folder: "/home/me/my-app", Next: "keylatch setup devcontainer"}
}

func (w *attachWorld) list(lines ...string) { w.listing = strings.Join(lines, "\n") + "\n" }

func TestAgentIsFoundByNameAndUsedByExactID(t *testing.T) {
	w, a := newAttachWorld(t, newBox(otherID, "agent-two"), newBox(boxID, "agent"))
	a.Agent = "agent"
	if err := a.Find(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.info.ID != boxID {
		t.Fatalf("id = %s", a.info.ID)
	}
	if err := a.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range w.calls {
		if c.args[0] == "network" || c.args[0] == "exec" {
			if !contains(c.args, boxID) || contains(c.args, "agent") {
				t.Errorf("not aimed at the exact id: %v", c.args[:min(len(c.args), 6)])
			}
		}
	}
	if !w.has("network", "connect", "keylatch-test_agents", boxID) {
		t.Fatal("the container was not connected")
	}
}

func TestANameThatCouldBeAnOptionNeverReachesDocker(t *testing.T) {
	for _, name := range []string{"--privileged", "-x", "a b", "a;b", "/etc", "a\nb", "../x"} {
		w, a := newAttachWorld(t, newBox(boxID, "agent"))
		a.Agent = name
		err := a.Find(context.Background())
		if !errors.Is(err, onboarding.ErrContainerNone) {
			t.Errorf("%q: err = %v", name, err)
		}
		if len(w.calls) != 0 {
			t.Errorf("%q: docker was called", name)
		}
	}
}

func TestAnIDPrefixThatIsAnotherContainersNameIsNotTakenForIt(t *testing.T) {
	w, a := newAttachWorld(t, newBox(boxID, "web"))
	a.Agent = "aaaa"
	if err := a.Find(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.info.ID != boxID {
		t.Fatal(a.info.ID)
	}
	// A name that docker resolves to some other container is refused.
	w.boxes = []box{newBox(boxID, "aaaa-but-not-this")}
	a.ref, a.info = "", nil
	a.Agent = "zzz"
	w.on = func([]string, []byte) ([]byte, error) { return json.Marshal(newBox(boxID, "other")) }
	if err := a.Find(context.Background()); !errors.Is(err, onboarding.ErrContainerNone) {
		t.Fatalf("err = %v", err)
	}
}

func TestAStoppedOrMissingContainerIsRefused(t *testing.T) {
	stopped := newBox(boxID, "agent")
	stopped["State"] = map[string]any{"Running": false}
	for name, boxes := range map[string][]box{"missing": nil, "stopped": {stopped}} {
		_, a := newAttachWorld(t, boxes...)
		a.Agent = "agent"
		if err := a.Find(context.Background()); !errors.Is(err, onboarding.ErrContainerNone) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestContainersThatControlDockerAreRefused(t *testing.T) {
	secrets := "keylatch-test-secrets"
	for name, b := range map[string]box{
		"privileged":     newBox(boxID, "c").host("Privileged", true),
		"host pid":       newBox(boxID, "c").host("PidMode", "host"),
		"pid of another": newBox(boxID, "c").host("PidMode", "container:x"),
		"host network":   newBox(boxID, "c").host("NetworkMode", "host"),
		"host ipc":       newBox(boxID, "c").host("IpcMode", "host"),
		"host user ns":   newBox(boxID, "c").host("UsernsMode", "host"),
		"sys admin":      newBox(boxID, "c").host("CapAdd", []string{"SYS_ADMIN"}),
		"cap prefix":     newBox(boxID, "c").host("CapAdd", []string{"cap_sys_module"}),
		"all caps":       newBox(boxID, "c").host("CapAdd", []string{"ALL"}),
		"device":         newBox(boxID, "c").host("Devices", []any{map[string]any{"PathOnHost": "/dev/sda"}}),
		"socket":         newBox(boxID, "c").mount("", "/var/run/docker.sock", "/var/run/docker.sock"),
		"socket moved":   newBox(boxID, "c").mount("", "/var/run/docker.sock", "/tmp/x"),
		"socket renamed": newBox(boxID, "c").mount("", "/tmp/x", "/run/docker.sock"),
		"socket raw":     newBox(boxID, "c").mount("", "/var/run/docker.sock.raw", "/x"),
		"rootless":       newBox(boxID, "c").mount("", "/run/user/1000/docker.sock", "/x"),
		"podman":         newBox(boxID, "c").mount("", "/run/podman/podman.sock", "/x"),
		"run folder":     newBox(boxID, "c").mount("", "/var/run", "/host-run"),
		"run":            newBox(boxID, "c").mount("", "/run", "/host-run"),
		"user run":       newBox(boxID, "c").mount("", "/run/user/1000", "/x"),
		"root":           newBox(boxID, "c").mount("", "/", "/host"),
		"docker data":    newBox(boxID, "c").mount("", "/var/lib/docker/volumes", "/x"),
		"docker host":    newBox(boxID, "c").config("Env", []string{"DOCKER_HOST=tcp://10.0.0.1:2375"}),
		"windows pipe":   newBox(boxID, "c").mount("", `\\.\pipe\docker_engine`, `\\.\pipe\docker_engine`),
		"secrets volume": newBox(boxID, "c").mount(secrets, "/var/lib/docker/volumes/x/_data", "/s"),
		"the gateway": newBox(boxID, "c").config("Labels", map[string]string{
			"com.docker.compose.project": "keylatch-test", "com.docker.compose.service": "keylatch"}),
	} {
		t.Run(name, func(t *testing.T) {
			w, a := newAttachWorld(t, b)
			a.Agent = "c"
			a.Stack.Project = "keylatch-test"
			err := a.Find(context.Background())
			if !errors.Is(err, onboarding.ErrContainerControlsDocker) {
				t.Fatalf("err = %v", err)
			}
			var n *onboarding.NextStepError
			if !errors.As(err, &n) || !strings.HasPrefix(n.Message, "This container controls Docker, so Keylatch cannot protect your keys from it. ") {
				t.Fatalf("message = %v", err)
			}
			for _, c := range w.calls {
				if c.args[0] != "inspect" {
					t.Errorf("docker was asked to %v before refusing", c.args[0])
				}
			}
		})
	}
}

func TestOrdinaryDevContainersAreAccepted(t *testing.T) {
	b := newBox(boxID, "c").host("CapAdd", []string{"SYS_PTRACE"}).
		mount("", "/home/me/my-app", "/workspaces/my-app").
		mount("", "/tmp/.X11-unix", "/tmp/.X11-unix").
		mount("vscode-extensions", "/var/lib/docker/volumes/vscode-extensions/_data", "/home/vscode/.vscode-server")
	_, a := newAttachWorld(t, b)
	a.Agent = "c"
	if err := a.Find(context.Background()); err != nil {
		t.Fatal(err)
	}
}

const folderLabel = FolderLabel

func TestDevContainerLookup(t *testing.T) {
	line := func(id, name, folder string) string { return id + "\t" + name + "\t" + folder }
	t.Run("none", func(t *testing.T) {
		w, a := newAttachWorld(t)
		w.list()
		if err := a.Find(context.Background()); !errors.Is(err, onboarding.ErrDevContainerNone) {
			t.Fatalf("err = %v", err)
		}
		if !w.has("--filter", "label="+folderLabel) {
			t.Fatalf("calls = %v", w.calls)
		}
	})
	t.Run("another folder", func(t *testing.T) {
		w, a := newAttachWorld(t, newBox(boxID, "x"))
		w.list(line(boxID, "x", "/home/me/other-app"), line(otherID, "y", "/home/me/my-app-2"))
		if err := a.Find(context.Background()); !errors.Is(err, onboarding.ErrDevContainerNone) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("one", func(t *testing.T) {
		w, a := newAttachWorld(t, newBox(boxID, "x"))
		w.list(line(boxID, "x", "/home/me/my-app"))
		if err := a.Find(context.Background()); err != nil {
			t.Fatal(err)
		}
		if a.Title() != `the dev container for "my-app"` {
			t.Fatal(a.Title())
		}
	})
	t.Run("from a folder inside the project", func(t *testing.T) {
		w, a := newAttachWorld(t, newBox(boxID, "x"))
		a.Folder = "/home/me/my-app/src/deep"
		w.list(line(boxID, "x", "/home/me/my-app"))
		if err := a.Find(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("the deepest project wins", func(t *testing.T) {
		w, a := newAttachWorld(t, newBox(boxID, "inner"), newBox(otherID, "outer"))
		a.Folder = "/home/me/mono/app"
		w.list(line(otherID, "outer", "/home/me/mono"), line(boxID, "inner", "/home/me/mono/app"))
		if err := a.Find(context.Background()); err != nil {
			t.Fatal(err)
		}
		if a.info.ID != boxID {
			t.Fatal("took the outer project")
		}
	})
	t.Run("several", func(t *testing.T) {
		w, a := newAttachWorld(t, newBox(boxID, "one"), newBox(otherID, "two"))
		w.list(line(boxID, "one", "/home/me/my-app"), line(otherID, "two", "/home/me/my-app"))
		if err := a.Find(context.Background()); !errors.Is(err, onboarding.ErrDevContainerSeveral) {
			t.Fatalf("err = %v", err)
		}
		pick := &pickAsker{answer: "two"}
		if err := a.Choose(context.Background(), pick); err != nil {
			t.Fatal(err)
		}
		if err := a.Find(context.Background()); err != nil {
			t.Fatal(err)
		}
		if a.info.ID != otherID || strings.Join(pick.choices, ",") != "one,two" {
			t.Fatalf("id %s choices %v", a.info.ID, pick.choices)
		}
	})
	t.Run("a line that is not an id is ignored", func(t *testing.T) {
		w, a := newAttachWorld(t, newBox(boxID, "x"))
		w.list(line("--privileged", "x", "/home/me/my-app"), "garbage")
		if err := a.Find(context.Background()); !errors.Is(err, onboarding.ErrDevContainerNone) {
			t.Fatalf("err = %v", err)
		}
	})
}

type pickAsker struct {
	answer  string
	choices []string
}

func (p *pickAsker) Ask(_ context.Context, _ string, choices []string) (string, error) {
	p.choices = choices
	return p.answer, nil
}
func (p *pickAsker) Secret(context.Context, string) (string, error) { return "", errors.New("no") }

// execCall is the call that ran the install script, the one that sent the pass.
func execCall(w *attachWorld) *call {
	for i := range w.calls {
		if w.calls[i].args[0] == "exec" && strings.Contains(w.calls[i].args[len(w.calls[i].args)-1], "KEYLATCH_BLOCK") {
			return &w.calls[i]
		}
	}
	return nil
}

func execCount(w *attachWorld) (n int) {
	for _, c := range w.calls {
		if c.args[0] == "exec" {
			n++
		}
	}
	return n
}

func TestTheUserIsTheContainersOwn(t *testing.T) {
	meta := func(v string) string { return v }
	for name, tc := range map[string]struct {
		b    box
		want string
	}{
		"root":             {newBox(boxID, "c"), ""},
		"image user":       {newBox(boxID, "c").config("User", "node"), "node"},
		"numeric":          {newBox(boxID, "c").config("User", "1000:1000"), "1000:1000"},
		"remote user":      {newBox(boxID, "c").config("User", "root").config("Labels", map[string]string{metadataLabel: meta(`[{"remoteUser":"vscode"}]`)}), "vscode"},
		"last remote user": {newBox(boxID, "c").config("Labels", map[string]string{metadataLabel: `[{"remoteUser":"a"},{"remoteUser":"b"}]`}), "b"},
		"container user":   {newBox(boxID, "c").config("Labels", map[string]string{metadataLabel: `[{"containerUser":"dev"}]`}), "dev"},
	} {
		t.Run(name, func(t *testing.T) {
			w, a := newAttachWorld(t, tc.b)
			a.Agent = "c"
			ctx := context.Background()
			if err := a.Find(ctx); err != nil {
				t.Fatal(err)
			}
			if err := a.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			c := execCall(w)
			got := ""
			for i, x := range c.args {
				if x == "--user" {
					got = c.args[i+1]
				}
			}
			if got != tc.want {
				t.Fatalf("user = %q, want %q: %v", got, tc.want, c.args[:5])
			}
		})
	}
}

func TestAUserThatCouldBeAnOptionIsRefused(t *testing.T) {
	for _, u := range []string{"-x", "a b", "${localEnv:USER}", "a;b"} {
		w, a := newAttachWorld(t, newBox(boxID, "c").config("User", u))
		a.Agent = "c"
		ctx := context.Background()
		if err := a.Find(ctx); err != nil {
			t.Fatal(err)
		}
		if err := a.Connect(ctx); !errors.Is(err, onboarding.ErrContainerUser) {
			t.Errorf("%q: err = %v", u, err)
		}
		if execCall(w) != nil {
			t.Errorf("%q: exec ran", u)
		}
	}
}

func TestThePassTravelsOnStandardInputOnly(t *testing.T) {
	w, a := newAttachWorld(t, newBox(boxID, "c"))
	a.Agent = "c"
	ctx := context.Background()
	if err := a.Find(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	c := execCall(w)
	if string(c.stdin) != canary+"\n" {
		t.Fatalf("stdin = %q", c.stdin)
	}
	if !contains(c.args, "-i") {
		t.Fatal("no -i")
	}
	for _, call := range w.calls {
		if strings.Contains(strings.Join(call.args, " "), canary) {
			t.Fatalf("the pass is in the arguments of %v", call.args[:2])
		}
	}
	script := c.args[len(c.args)-1]
	for _, want := range []string{"umask 077", beginMark, endMark, "http://172.30.4.2:7878", `"$d/token"`, "<<'KEYLATCH_BLOCK'"} {
		if !strings.Contains(script, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	if strings.Contains(script, canary) {
		t.Fatal("the pass is in the script")
	}
}

func TestEverythingTheContainerRunsAsksNothingOfTheHost(t *testing.T) {
	_, a := newAttachWorld(t, newBox(boxID, "c"))
	for name, s := range map[string]string{"install": a.installScript(), "read": a.readScript(), "try": a.tryScript()} {
		for _, bad := range []string{"sudo", "chmod 777", "curl -H", "Authorization: Bearer " + canary} {
			if strings.Contains(s, bad) {
				t.Errorf("%s script contains %q", name, bad)
			}
		}
	}
	if !strings.Contains(a.tryScript(), "--config -") || strings.Contains(a.tryScript(), "-H ") {
		t.Fatal("the request must read its header from standard input")
	}
}

func TestConnectedChecksTheNetworkTheTokenAndTheBlock(t *testing.T) {
	ctx := context.Background()
	net := "keylatch-test_agents"
	t.Run("not on the network", func(t *testing.T) {
		_, a := newAttachWorld(t, newBox(boxID, "c"))
		a.Agent = "c"
		_ = a.Find(ctx)
		if err := a.Connected(ctx); !errors.Is(err, onboarding.ErrContainerConnect) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a rebuilt container has nothing", func(t *testing.T) {
		w, a := newAttachWorld(t, newBox(boxID, "c").joined(net))
		w.exec = func([]string, []byte) ([]byte, error) { return nil, &ExitError{Err: errors.New("exit status 4")} }
		a.Agent = "c"
		_ = a.Find(ctx)
		if err := a.Connected(ctx); !errors.Is(err, onboarding.ErrContainerDeliver) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("an old pass", func(t *testing.T) {
		w, a := newAttachWorld(t, newBox(boxID, "c").joined(net))
		w.exec = func([]string, []byte) ([]byte, error) { return []byte("old"), nil }
		a.Agent = "c"
		_ = a.Find(ctx)
		if err := a.Connected(ctx); !errors.Is(err, onboarding.ErrContainerDeliver) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("current", func(t *testing.T) {
		w, a := newAttachWorld(t, newBox(boxID, "c").joined(net))
		w.exec = func([]string, []byte) ([]byte, error) { return []byte(canary + "\n"), nil }
		a.Agent = "c"
		_ = a.Find(ctx)
		if err := a.Connected(ctx); err != nil {
			t.Fatal(err)
		}
		if w.has("network", "connect") {
			t.Fatal("connected again")
		}
	})
}

func TestTryNeedsAnOKAnswerFromInside(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		out  string
		err  error
		want *onboarding.NextStepError
	}{
		"ok":        {"200", nil, nil},
		"refused":   {"401", nil, onboarding.ErrDockerTryFailed},
		"not found": {"404", nil, onboarding.ErrDockerTryFailed},
		"failed":    {"", &ExitError{Err: errors.New("exit status 7")}, onboarding.ErrDockerTryFailed},
		"no curl":   {"", exitCode127(t), onboarding.ErrContainerNoCurl},
	} {
		t.Run(name, func(t *testing.T) {
			w, a := newAttachWorld(t, newBox(boxID, "c"))
			w.exec = func([]string, []byte) ([]byte, error) { return []byte(tc.out), tc.err }
			a.Agent = "c"
			_ = a.Find(ctx)
			err := a.Try(ctx)
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v", err)
			}
			if c := execCall(w); c != nil && c.stdin != nil {
				t.Fatal("the try script needs no input")
			}
		})
	}
}

func exitCode127(t *testing.T) error { return &ExitError{Err: exitWith(t, 127)} }

func TestAFailureShowsTheCommandToRepeat(t *testing.T) {
	_, a := newAttachWorld(t, nil...)
	a.Agent = "gone"
	a.Next = "keylatch setup docker --agent gone"
	err := a.Find(context.Background())
	var n *onboarding.NextStepError
	if !errors.As(err, &n) || n.Next != a.Next {
		t.Fatalf("err = %v", err)
	}
	if onboarding.ErrContainerNone.Next == a.Next {
		t.Fatal("the catalogue value was changed")
	}
}

func TestReadyNeedsTheGatewayFromSetupDocker(t *testing.T) {
	w, a := newAttachWorld(t)
	w.on = func(args []string, _ []byte) ([]byte, error) {
		return nil, &ExitError{Err: errors.New("exit 1")}
	}
	if err := a.Ready(context.Background()); !errors.Is(err, onboarding.ErrAttachGateway) {
		t.Fatalf("err = %v", err)
	}
}

func TestReachesDocker(t *testing.T) {
	for p, want := range map[string]bool{
		"/var/run/docker.sock": true, "//var//run/docker.sock": true, "/var/run/../run/docker.sock": true,
		"/workspaces/app": false, "/home/me/app": false, "/tmp/.X11-unix": false, "": false,
		"/var/lib/dockerish": false, "/run/user/1000/wayland-0": false, "/var/lib/docker/volumes/x/_data": true,
	} {
		if got := reachesDocker(p); got != want {
			t.Errorf("reachesDocker(%q) = %v", p, got)
		}
	}
}

func TestAPassThatCouldBreakOutOfACurlConfigLineIsNotDelivered(t *testing.T) {
	for _, tok := range []string{"a\"b", "a b", "a\\b"} {
		w, a := newAttachWorld(t, newBox(boxID, "c"))
		w.pass = tok
		a.Agent = "c"
		ctx := context.Background()
		if err := a.Find(ctx); err != nil {
			t.Fatal(err)
		}
		if err := a.Connect(ctx); !errors.Is(err, onboarding.ErrDockerNoToken) {
			t.Errorf("%q: err = %v", tok, err)
		}
		if execCall(w) != nil {
			t.Errorf("%q: the pass was sent", tok)
		}
	}
}

func findAgent(t *testing.T, b box) (*attachWorld, *Attach, error) {
	t.Helper()
	w, a := newAttachWorld(t, b)
	a.Agent = "c"
	return w, a, a.Find(context.Background())
}

func TestMountsOfKeylatchsOwnStateAreRefused(t *testing.T) {
	root := t.TempDir()
	state := root + "/home/me/.config/keylatch"
	project := root + "/home/me/project"
	for _, d := range []string{state + "/docker", project, root + "/elsewhere"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sources := map[string]string{
		"the state":         state,
		"below the state":   state + "/docker",
		"the home folder":   root + "/home/me",
		"the config folder": root + "/home/me/.config",
		"/home":             "/home",
		"/Users":            "/Users",
		"/root":             "/root",
		"/etc":              "/etc",
		"/dev":              "/dev",
		"/proc/1":           "/proc/1",
		"/sys/kernel":       "/sys/kernel",
		"/boot":             "/boot",
	}
	// Making a link needs a right that a Windows account may not have.
	if os.Symlink(state, root+"/elsewhere/link") == nil && os.Symlink(root+"/home/me", root+"/elsewhere/homelink") == nil {
		sources["a link to it"], sources["a link to the home"] = root+"/elsewhere/link", root+"/elsewhere/homelink"
	}
	for name, src := range sources {
		t.Run(name, func(t *testing.T) {
			_, a := newAttachWorld(t, newBox(boxID, "c").mount("", src, "/mnt/x"))
			a.goos = runtimeOS // real folders of this computer
			a.Stack.Protected = []string{state}
			a.Agent = "c"
			if err := a.Find(context.Background()); !errors.Is(err, onboarding.ErrContainerControlsDocker) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	t.Run("the project is fine", func(t *testing.T) {
		b := newBox(boxID, "c").mount("", project, "/workspaces/p")
		if runtime.GOOS != "windows" {
			// Paths that start with a slash are not folders of the person on Windows.
			b = b.mount("", "/etc/ssl/certs", "/certs").mount("", "/dev/shm", "/dev/shm")
		}
		_, a := newAttachWorld(t, b)
		a.goos = runtimeOS // real folders of this computer
		a.Stack.Protected = []string{state}
		a.Agent = "c"
		if err := a.Find(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestMoreHostConfigIsRefused(t *testing.T) {
	for name, b := range map[string]box{
		"cgroup namespace": newBox(boxID, "c").host("CgroupnsMode", "host"),
		"uts namespace":    newBox(boxID, "c").host("UTSMode", "host"),
		"network of other": newBox(boxID, "c").host("NetworkMode", "container:abc"),
		"ipc of other":     newBox(boxID, "c").host("IpcMode", "container:abc"),
		"pid of other":     newBox(boxID, "c").host("PidMode", "container:abc"),
		"device rules":     newBox(boxID, "c").host("DeviceCgroupRules", []string{"c *:* rwm"}),
		"nvidia runtime":   newBox(boxID, "c").host("Runtime", "nvidia"),
		"net admin":        newBox(boxID, "c").host("CapAdd", []string{"NET_ADMIN"}),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := findAgent(t, b); !errors.Is(err, onboarding.ErrContainerControlsDocker) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	for _, rt := range []string{"", "runc", "runsc", "kata-runtime", "kata"} {
		if _, _, err := findAgent(t, newBox(boxID, "c").host("Runtime", rt)); err != nil {
			t.Errorf("runtime %q refused: %v", rt, err)
		}
	}
}

func TestTurnedOffConfinementIsAskedAboutNotRefused(t *testing.T) {
	ctx := context.Background()
	b := newBox(boxID, "c").host("SecurityOpt", []string{"seccomp=unconfined", "apparmor:unconfined"})
	_, a, err := findAgent(t, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Protected(ctx); !errors.Is(err, onboarding.ErrContainerWeak) {
		t.Fatalf("err = %v", err)
	}
	no := &pickAsker{answer: "no"}
	if err := a.ConfirmWeak(ctx, no); !errors.Is(err, onboarding.ErrContainerDeclined) {
		t.Fatalf("err = %v", err)
	}
	if err := a.Protected(ctx); err == nil {
		t.Fatal("declined, yet allowed")
	}
	ask := &pickAsker{answer: " YES "}
	if err := a.ConfirmWeak(ctx, ask); err != nil {
		t.Fatal(err)
	}
	if err := a.Protected(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(a.weakened(), ","); got != "seccomp,AppArmor" {
		t.Fatalf("weakened = %s", got)
	}
	for _, opt := range []string{"systempaths=unconfined", "label=disable", "label:disable"} {
		_, a, _ := findAgent(t, newBox(boxID, "c").host("SecurityOpt", []string{opt}))
		if len(a.weakened()) != 1 {
			t.Errorf("%s not noticed", opt)
		}
	}
	_, a, _ = findAgent(t, newBox(boxID, "c").host("SecurityOpt", []string{"no-new-privileges", "seccomp=profile.json"}))
	if len(a.weakened()) != 0 {
		t.Fatal("a custom profile is not an off switch")
	}
}

func TestEachContainerHasAPassOfItsOwnThatSurvivesARebuild(t *testing.T) {
	actor := func(id, name, folder string) string {
		_, a := newAttachWorld(t, newBox(id, name))
		a.info = &inspected{ID: id, Name: "/" + name}
		a.folder = folder
		return a.Actor()
	}
	a1 := actor(boxID, "web", "")
	if a1 != actor(otherID, "web", "") {
		t.Fatal("a rebuilt container has a new actor")
	}
	if a1 == actor(boxID, "db", "") {
		t.Fatal("two containers share an actor")
	}
	d1 := actor(boxID, "x-1", "/home/me/my-app")
	if d1 != actor(otherID, "y-2", "/home/me/my-app") || d1 == actor(boxID, "x-1", "/home/me/other") {
		t.Fatal("a dev container is named by its folder")
	}
	for _, s := range []string{a1, d1, actor(boxID, "-- weird NAME!!", ""), actor(boxID, strings.Repeat("a", 90), ""), actor(boxID, "!!!", "")} {
		if !actorRE.MatchString(s) {
			t.Errorf("%q is not a valid actor", s)
		}
	}
	if actor(boxID, "web", "") == "docker-agents" {
		t.Fatal("shares the pass of setup docker")
	}

	w, a := newAttachWorld(t, newBox(boxID, "web"))
	a.Agent = "web"
	if err := a.Find(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.PassCreate(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := w.calls[len(w.calls)-1].args
	if !contains(last, a.Actor()) || !contains(last, "/tokens/t/"+a.Actor()) || contains(last, "docker-agents") {
		t.Fatalf("create = %v", last)
	}
}

func TestADevContainerOfAnotherFolderNeedsAYes(t *testing.T) {
	ctx := context.Background()
	w, a := newAttachWorld(t, newBox(boxID, "x"))
	a.Folder = "/home/me/mono/app"
	w.list(boxID + "\tx\t/home/me/mono")
	if err := a.Find(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.FolderChecked(ctx); !errors.Is(err, onboarding.ErrContainerFolder) {
		t.Fatalf("err = %v", err)
	}
	if err := a.ConfirmFolder(ctx, &pickAsker{answer: ""}); !errors.Is(err, onboarding.ErrContainerDeclined) {
		t.Fatalf("err = %v", err)
	}
	if err := a.ConfirmFolder(ctx, &pickAsker{answer: "yes"}); err != nil {
		t.Fatal(err)
	}
	if err := a.FolderChecked(ctx); err != nil {
		t.Fatal(err)
	}
	// The folder itself, and a container named by hand, need no question.
	w, a = newAttachWorld(t, newBox(boxID, "x"))
	w.list(boxID + "\tx\t/home/me/my-app")
	_ = a.Find(ctx)
	if err := a.FolderChecked(ctx); err != nil {
		t.Fatal(err)
	}
	_, a, _ = findAgent(t, newBox(boxID, "c"))
	if err := a.FolderChecked(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestDescribeNamesTheContainerItsImageAndItsShortID(t *testing.T) {
	_, a, err := findAgent(t, newBox(boxID, "c").config("Image", "mcr.microsoft.com/devcontainers/go:1"))
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Describe(); got != `container "c", image "mcr.microsoft.com/devcontainers/go:1", id aaaaaaaaaaaa` {
		t.Fatal(got)
	}
}

func TestAFileOfThisComputerWhereThePassWouldGoRefusesTheContainer(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		b    box
		want bool
	}{
		"home bind":       {newBox(boxID, "c").mount("", "/srv/h", "/home/vscode"), true},
		"home parent":     {newBox(boxID, "c").mount("", "/srv/h", "/home"), true},
		"config bind":     {newBox(boxID, "c").mount("", "/srv/h", "/home/vscode/.config"), true},
		"state bind":      {newBox(boxID, "c").mount("", "/srv/h", "/home/vscode/.config/keylatch"), true},
		"profile bind":    {newBox(boxID, "c").mount("", "/srv/h/rc", "/home/vscode/.bashrc"), true},
		"project bind":    {newBox(boxID, "c").mount("", "/srv/p", "/workspaces/p"), false},
		"other home file": {newBox(boxID, "c").mount("", "/srv/h/gitconfig", "/home/vscode/.gitconfig"), false},
		"home volume":     {newBox(boxID, "c").mount("vscode-home", "", "/home/vscode"), false},
	} {
		t.Run(name, func(t *testing.T) {
			w, a, err := findAgent(t, tc.b)
			if err != nil {
				t.Fatal(err)
			}
			err = a.Connect(ctx)
			if tc.want != errors.Is(err, onboarding.ErrContainerHostFolder) {
				t.Fatalf("err = %v", err)
			}
			if tc.want && execCall(w) != nil {
				t.Fatal("the pass was sent")
			}
			if !tc.want && err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestALinkThatLeadsOutOfTheHomeIsNotWrittenThrough(t *testing.T) {
	script := (&Attach{Stack: &Stack{subnet: netip.MustParsePrefix("172.30.4.0/24")}}).installScript()
	for _, want := range []string{`[ ! -L "$f" ] || exit 5`, `"$h/.config" "$d" "$d/token" "$p"`, `pwd -P`, `case $r in "$h"/*) ;; *) exit 5 ;; esac`, "set -C"} {
		if !strings.Contains(script, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	w, a, _ := findAgent(t, newBox(boxID, "c"))
	w.exec = func([]string, []byte) ([]byte, error) {
		return nil, &ExitError{Err: exitWith(t, 5)}
	}
	if err := a.Connect(context.Background()); !errors.Is(err, onboarding.ErrContainerLink) {
		t.Fatalf("err = %v", err)
	}
}

// exitWith is the error of a program that ended with code, made by running
// this test binary, so it needs no shell.
func exitWith(t *testing.T, code int) error {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperExitsWithTheGivenCode$")
	cmd.Env = append(os.Environ(), "KEYLATCH_HELPER_EXIT="+strconv.Itoa(code))
	err := cmd.Run()
	if err == nil {
		t.Fatal("the helper did not fail")
	}
	return err
}

func TestHelperExitsWithTheGivenCode(t *testing.T) {
	if v := os.Getenv("KEYLATCH_HELPER_EXIT"); v != "" {
		n, _ := strconv.Atoi(v)
		os.Exit(n)
	}
}

func TestWhatTheContainerSaysIsCappedTimedAndChecked(t *testing.T) {
	ctx := context.Background()
	t.Run("every script has a time limit", func(t *testing.T) {
		w, a, _ := findAgent(t, newBox(boxID, "c"))
		_ = a.Connect(ctx)
		_ = a.Try(ctx)
		n := 0
		for _, c := range w.calls {
			if c.args[0] == "exec" {
				n++
				if !c.limited {
					t.Errorf("an exec has no time limit")
				}
			}
		}
		if n < 2 {
			t.Fatal("no exec ran")
		}
	})
	t.Run("a long reply", func(t *testing.T) {
		w, a, _ := findAgent(t, newBox(boxID, "c").joined("keylatch-test_agents"))
		w.exec = func([]string, []byte) ([]byte, error) { return []byte(strings.Repeat("x", maxReply+1)), nil }
		if err := a.Connected(ctx); !errors.Is(err, onboarding.ErrContainerDeliver) {
			t.Fatalf("err = %v", err)
		}
		if err := a.Try(ctx); !errors.Is(err, onboarding.ErrDockerTryFailed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a malformed home", func(t *testing.T) {
		for _, where := range []string{"", "/home/x\n", "/home/x\n/y\n/z\n", "home\n/y\n", "/h\n\x1b[31m\n", "/h\nrel\n"} {
			w, a, _ := findAgent(t, newBox(boxID, "c"))
			w.where = where
			if err := a.Connect(ctx); !errors.Is(err, onboarding.ErrContainerDeliver) {
				t.Errorf("%q: err = %v", where, err)
			}
			if execCall(w) != nil {
				t.Errorf("%q: the pass was sent", where)
			}
		}
	})
	t.Run("only three digits are a status", func(t *testing.T) {
		for _, out := range []string{"2000", "20", "OK", "200\n200", "200 "} {
			w, a, _ := findAgent(t, newBox(boxID, "c"))
			w.exec = func([]string, []byte) ([]byte, error) { return []byte(out), nil }
			if err := a.Try(ctx); out != "200 " && !errors.Is(err, onboarding.ErrDockerTryFailed) {
				t.Errorf("%q: err = %v", out, err)
			}
		}
	})
}

func TestTheGatewayHasToAcceptThePassEvenIfTheContainerSays200(t *testing.T) {
	w, a, _ := findAgent(t, newBox(boxID, "c"))
	w.exec = func([]string, []byte) ([]byte, error) { return []byte("200"), nil }
	w.probe = "401"
	if err := a.Try(context.Background()); !errors.Is(err, onboarding.ErrDockerTryFailed) {
		t.Fatalf("err = %v", err)
	}
	w.probe = "200"
	if err := a.Try(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range w.calls {
		if c.args[0] == "run" && !contains(c.args, a.Stack.Network()) {
			t.Fatal("the request did not come from the agents' network")
		}
	}
}

func TestOutputIsCapped(t *testing.T) {
	var c capped
	if _, err := c.Write(make([]byte, maxOutput)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{1}); !errors.Is(err, errTooMuch) {
		t.Fatalf("err = %v", err)
	}
}

func TestARefusalSaysWhatToChange(t *testing.T) {
	for want, b := range map[string]box{
		"Start it without --privileged.":                          newBox(boxID, "c").host("Privileged", true),
		`Start it without --pid="host".`:                          newBox(boxID, "c").host("PidMode", "host"),
		`Start it without --network="host".`:                      newBox(boxID, "c").host("NetworkMode", "host"),
		`Start it without --cap-add "SYS_ADMIN".`:                 newBox(boxID, "c").host("CapAdd", []string{"SYS_ADMIN"}),
		`Stop mounting "/var/run/docker.sock" into it.`:           newBox(boxID, "c").mount("", "/var/run/docker.sock", "/x"),
		"Remove the DOCKER_HOST setting from it.":                 newBox(boxID, "c").config("Env", []string{"DOCKER_HOST=tcp://x"}),
		`Start it without --runtime "nvidia".`:                    newBox(boxID, "c").host("Runtime", "nvidia"),
		`Stop mounting anything at "/var/run/docker.sock" in it.`: newBox(boxID, "c").mount("v", "", "/var/run/docker.sock"),
	} {
		_, _, err := findAgent(t, b)
		var n *onboarding.NextStepError
		if !errors.As(err, &n) || !strings.HasSuffix(n.Message, want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	_, a, _ := findAgent(t, newBox(boxID, "c").host("SecurityOpt", []string{"seccomp=unconfined"}))
	var n *onboarding.NextStepError
	if err := a.Protected(context.Background()); !errors.As(err, &n) || !strings.Contains(n.Message, `--security-opt "seccomp=unconfined"`) {
		t.Errorf("weak: %v", err)
	}
	if err := a.ConfirmWeak(context.Background(), &pickAsker{answer: "no"}); !errors.As(err, &n) || !strings.Contains(n.Message, "start it without --security-opt") {
		t.Errorf("declined: %v", err)
	}
	w, a, _ := findAgent(t, newBox(boxID, "c").mount("", "/srv/h", "/home/vscode"))
	_ = w
	if err := a.Connect(context.Background()); !errors.As(err, &n) || !strings.Contains(n.Message, `Stop mounting "/srv/h" at "/home/vscode".`) {
		t.Errorf("host folder: %v", err)
	}
}

func TestOnWindowsADriveLetterDoesNotNeedTheSameCase(t *testing.T) {
	ctx := context.Background()
	w, a := newAttachWorld(t, newBox(boxID, "x"))
	a.goos = "windows"
	a.Folder = `C:\Work\My-App\src`
	w.list(boxID + "\tx\tc:/work/my-app")
	if err := a.Find(ctx); err != nil {
		t.Fatal(err)
	}
	w, a = newAttachWorld(t, newBox(boxID, "x"))
	a.goos = "windows"
	a.Folder = `C:\Work\My-App`
	w.list(boxID + "\tx\tc:\\work\\my-app\\")
	if err := a.Find(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.FolderChecked(ctx); err != nil {
		t.Fatalf("the same folder asked a question: %v", err)
	}
	if a.Title() != `the dev container for "my-app"` {
		t.Fatalf("title = %s", a.Title())
	}
	w, a = newAttachWorld(t, newBox(boxID, "x"))
	a.goos = "linux"
	a.Folder = "/Work/App"
	w.list(boxID + "\tx\t/work/app")
	if err := a.Find(ctx); !errors.Is(err, onboarding.ErrDevContainerNone) {
		t.Fatalf("case must matter on Linux: %v", err)
	}
}

// onSystem returns an Attach that applies the rules of another system.
func onSystem(t *testing.T, goos string, protected ...string) *Attach {
	t.Helper()
	_, a := newAttachWorld(t, newBox(boxID, "c"))
	a.goos = goos
	a.Stack.Protected = protected
	return a
}

func TestSourcesAreJudgedByTheRulesOfTheComputerTheyAreOn(t *testing.T) {
	win := `C:\Users\Me\.config\keylatch`
	for goos, tc := range map[string]struct {
		protected string
		refused   []string
		allowed   []string
	}{
		"windows": {win, []string{
			`C:\Users\Me`, `c:\users\me\.config`, `C:/USERS/ME/.CONFIG/KEYLATCH/docker`, `C:\`,
			"/run/desktop/mnt/host/c/Users/Me", "/run/desktop/mnt/host/C/users/me/.config/keylatch",
			"/mnt/host/c/Users",
			// Anything else that starts with a slash is inside Docker's machine, or unknown.
			"/var/lib/docker/volumes/x/_data", "/home", "/etc", "/proc/1", "/sys/kernel", "/boot", "/dev", "/root", "/tmp/x", "/Users/Me",
			"/run/desktop/mnt/host/wsl/x", "/run/desktop/mnt/host/cc/x",
			`\\server\share`, `//./pipe/docker_engine`, "relative/dir", "~/x",
		}, []string{`C:\Users\Me\project`, `D:\work`, "/run/desktop/mnt/host/d/work", "/run/desktop/mnt/host/c/Users/Other/project"}},
		"linux": {"/home/me/.config/keylatch", []string{
			"/home/me", "/home/me/.config", "/home/me/.config/keylatch/docker", "/home", "/etc", "/proc/1", "/sys/kernel", "/boot", "/dev", "/root", "/Users",
			`C:\Users`, "relative", "//server/share",
		}, []string{"/home/me/project", "/srv/data", "/etc/ssl/certs", "/dev/shm", "/home/Me"}},
		"darwin": {"/Users/me/.config/keylatch", []string{
			"/Users/me", "/USERS/ME/.config", "/host_mnt/Users/me", "/host_mnt/Users/me/.config/keylatch/docker", "/Users", "/etc",
		}, []string{"/Users/me/project", "/host_mnt/Users/me/project", "/Volumes/data"}},
	} {
		t.Run(goos, func(t *testing.T) {
			a := onSystem(t, goos, tc.protected)
			for _, src := range tc.refused {
				if src != "" && !a.reachesState(src) {
					t.Errorf("%q was accepted", src)
				}
			}
			for _, src := range tc.allowed {
				if a.reachesState(src) {
					t.Errorf("%q was refused", src)
				}
			}
		})
	}
}

func TestContainerSidePathsUseSlashRulesWhateverTheSystem(t *testing.T) {
	for _, p := range []string{"/var/lib/docker/volumes/x/_data", "/var/lib/docker", "/var/run/docker.sock", "/run/docker.sock", "/var/lib/containers/x", "/run/podman/podman.sock", "/var/run", "/run/user/1000"} {
		if !reachesDocker(p) {
			t.Errorf("%q is not refused", p)
		}
	}
	for _, c := range []struct {
		p, dir string
		want   bool
	}{
		{"/home/vscode/.config/keylatch", "/home/vscode", true}, {"/home/vscode", "/home/vscode/.config", false},
		{"/home/vscodes", "/home/vscode", false}, {"/a", "/", true}, {"/a/b", "/a/", true}, {`\a\b`, "/a", false},
	} {
		if got := within(c.p, c.dir); got != c.want {
			t.Errorf("within(%q, %q) = %v", c.p, c.dir, got)
		}
	}
	// Mounts in the container, on a Windows computer.
	for _, dest := range []string{"/home/vscode", "/home", "/home/vscode/.config", "/home/vscode/.config/keylatch", "/home/vscode/.bashrc"} {
		w, a := newAttachWorld(t, newBox(boxID, "c").mount("", `C:\proj`, dest))
		a.goos, a.Agent = "windows", "c"
		a.Stack.Protected = []string{`C:\Users\Me\.config\keylatch`}
		if err := a.Find(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := a.Connect(context.Background()); !errors.Is(err, onboarding.ErrContainerHostFolder) || execCall(w) != nil {
			t.Errorf("%s: %v", dest, err)
		}
	}
}

func TestOnWindowsAMountOfTheVMOrAnUnknownPlaceRefusesTheContainer(t *testing.T) {
	for _, src := range []string{"/var/lib/docker/volumes/x/_data", "/sys/kernel", "/proc/1", "/home", "/tmp/data"} {
		_, a := newAttachWorld(t, newBox(boxID, "c").mount("", src, "/mnt/x"))
		a.goos = "windows"
		a.Agent = "c"
		if err := a.Find(context.Background()); !errors.Is(err, onboarding.ErrContainerControlsDocker) {
			t.Errorf("%s: %v", src, err)
		}
	}
	_, a := newAttachWorld(t, newBox(boxID, "c").mount("", "/run/desktop/mnt/host/d/work", "/w").mount("", `D:\more`, "/m"))
	a.goos = "windows"
	a.Agent = "c"
	a.Stack.Protected = []string{`C:\Users\Me\.config\keylatch`}
	if err := a.Find(context.Background()); err != nil {
		t.Fatalf("projects on another drive were refused: %v", err)
	}
}

func TestTheDataOfTheContainerRuntimeIsRefusedWhateverTheSystem(t *testing.T) {
	cases := map[string]struct {
		home    string
		env     map[string]string
		refused []string
		allowed []string
	}{
		"linux": {"/home/me", map[string]string{"XDG_DATA_HOME": "/data/me"}, []string{
			"/home/me/.local/share/docker/volumes", "/home/me/.local/share/containers/storage", "/home/me/.local/share",
			"/data/me/docker", "/data/me/containers/storage", "/home/me/.docker", "/home/me/.local/share/rancher-desktop/lima",
		}, []string{"/home/me/project", "/home/me/.local/share/applications"}},
		"darwin": {"/Users/me", nil, []string{
			"/Users/me/Library/Containers/com.docker.docker/Data", "/Users/me/Library/Containers", "/Users/me/.colima/default",
			"/Users/me/.orbstack/data", "/Users/me/.rd/docker.sock", "/Users/me/Library/Group Containers/HUAQ24HBR6.dev.orbstack/data",
			"/Users/me/Library/Application Support/rancher-desktop/lima",
		}, []string{"/Users/me/project"}},
		"windows": {`C:\Users\Me`, map[string]string{"LOCALAPPDATA": `C:\Users\Me\AppData\Local`, "APPDATA": `C:\Users\Me\AppData\Roaming`, "ProgramData": `C:\ProgramData`}, []string{
			`C:\Users\Me\AppData\Local\Docker\wsl\disk`, `C:\Users\Me\AppData\Local`, `C:\ProgramData\DockerDesktop\vm-data`, `C:\ProgramData`,
			`C:\Users\Me\.docker`, `C:\Users\Me\.local\share\containers\storage`, "/run/desktop/mnt/host/c/ProgramData/DockerDesktop",
		}, []string{`C:\Users\Me\project`, `D:\work`}},
	}
	for goos, tc := range cases {
		t.Run(goos, func(t *testing.T) {
			env := func(k string) string { return tc.env[k] }
			a := onSystem(t, goos, RuntimeDataFolders(goos, tc.home, env)...)
			for _, src := range tc.refused {
				if !a.reachesState(src) {
					t.Errorf("%q was accepted", src)
				}
			}
			for _, src := range tc.allowed {
				if a.reachesState(src) {
					t.Errorf("%q was refused", src)
				}
			}
		})
	}
}

func TestInsideWSLTheWindowsSidePathsAreRefusedAsUnplaced(t *testing.T) {
	a := onSystem(t, "linux")
	for _, src := range []string{"/run/desktop/mnt/host/c/Users/me", "/mnt/host/c/x", "/mnt/wsl/docker-desktop-bind-mounts/Ubuntu/abc", "/mnt/wsl"} {
		if a.placed(src) || !a.reachesState(src) {
			t.Errorf("%q was placed", src)
		}
		if !strings.Contains(a.unplacedReason(src), "Run keylatch from Windows") {
			t.Errorf("%q: %s", src, a.unplacedReason(src))
		}
	}
	if !a.placed("/mnt/data") || !a.placed("/mnt/hosts/x") {
		t.Error("ordinary mounts are not placed")
	}
}

func TestOnWindowsAFolderInsideWSLSaysWhatToUseInstead(t *testing.T) {
	a := onSystem(t, "windows")
	msg := a.unplacedReason("/home/me/project")
	if !strings.Contains(msg, "inside WSL") || !strings.Contains(msg, `Windows drive, such as C:\Users\you\project`) || strings.Contains(msg, "Run keylatch inside WSL") {
		t.Fatalf("msg = %s", msg)
	}
	a.Stack.Protected = []string{`C:\Users\Me\.config\keylatch`}
	for _, src := range []string{"/host_mnt/c/Users/Me", "/host_mnt/C/users/me/.config/keylatch/x"} {
		if !a.placed(src) || !a.reachesState(src) {
			t.Errorf("%q: placed %v", src, a.placed(src))
		}
	}
	if a.reachesState("/host_mnt/d/work") {
		t.Error("another drive was refused")
	}
}

func TestADriveIsSetAsideBeforeDotDotIsCleaned(t *testing.T) {
	a := onSystem(t, "windows", `C:\Users\Me\.config\keylatch`)
	for in, want := range map[string]string{"C:/../x": "c:/x", `C:\..\..\Users\Me`: "c:/users/me", "c:": "c:/", `D:\a\..\b`: "d:/b"} {
		if got := a.slashed(in); got != want {
			t.Errorf("slashed(%q) = %q, want %q", in, got, want)
		}
	}
	if !a.reachesState(`C:\..\Users\Me`) || !a.reachesState("C:/Users/../Users/Me/.config") {
		t.Error("a path with .. got past")
	}
}

func TestThePrivateSpellingsOfTheMacSystemFolders(t *testing.T) {
	a := onSystem(t, "darwin", "/Users/me/.config/keylatch")
	for _, src := range []string{"/private/etc", "/private/etc/docker", "/private/var/root", "/var/root", "/private/var/run", "/private/var/run/docker.sock", "/private/var/lib/docker/volumes"} {
		if !a.reachesState(src) && !reachesDocker(src) {
			t.Errorf("%q was accepted", src)
		}
	}
	if a.reachesState("/private/tmp/work") {
		t.Error("a temporary folder was refused")
	}
}
