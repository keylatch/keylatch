package dockersetup

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os/exec"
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
	// exec answers a docker exec, by the script it runs.
	exec func(args []string, stdin []byte) ([]byte, error)
}

func newAttachWorld(t *testing.T, boxes ...box) (*attachWorld, *Attach) {
	t.Helper()
	w := &attachWorld{boxes: boxes}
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
			return tarOf(t, "agent", []byte(canary+"\n")), nil
		case "exec":
			if w.exec != nil {
				return w.exec(args, stdin)
			}
		}
		return nil, nil
	}}
	st := newStack(t, w.fakeDocker)
	st.subnet = netip.MustParsePrefix("172.30.4.0/24")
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
			if !errors.As(err, &n) || n.Message != "This container controls Docker, so Keylatch cannot protect your keys from it." {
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

func execCall(w *attachWorld) *call {
	for i := range w.calls {
		if w.calls[i].args[0] == "exec" {
			return &w.calls[i]
		}
	}
	return nil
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

func exitCode127(t *testing.T) error {
	t.Helper()
	err := exec.Command("sh", "-c", "exit 127").Run()
	if err == nil {
		t.Fatal("sh did not fail")
	}
	return &ExitError{Err: err}
}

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
		w.on = func(args []string, _ []byte) ([]byte, error) {
			switch args[0] {
			case "inspect":
				return json.Marshal(newBox(boxID, "c"))
			case "cp":
				return tarOf(t, "agent", []byte(tok)), nil
			}
			return nil, nil
		}
		a.Agent = "c"
		ctx := context.Background()
		if err := a.Find(ctx); err != nil {
			t.Fatal(err)
		}
		if err := a.Connect(ctx); !errors.Is(err, onboarding.ErrDockerNoToken) {
			t.Errorf("%q: err = %v", tok, err)
		}
		if execCall(w) != nil {
			t.Errorf("%q: exec ran", tok)
		}
	}
}
