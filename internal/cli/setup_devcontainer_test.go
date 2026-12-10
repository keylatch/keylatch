package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/dockersetup"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/onboarding"
)

const (
	ctrID    = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	ctrID2   = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	attachNW = "keylatch-gateway_agents"
)

// attachWorld is a computer with Docker, a gateway that setup docker already
// started, and running containers.
type attachWorld struct {
	*dockerWorld
	// boxes are the running containers, by id.
	boxes map[string]*ctr
	// folderOf lists the dev containers: id to project folder.
	folderOf map[string]string
	tryCode  string
	made     int
}

type ctr struct {
	name      string
	mounts    []map[string]string
	privilege bool
	user      string
	image     string
	secOpt    []string
	joined    bool
	token     string
	profile   bool
}

func newAttachWorld(t *testing.T, boxes ...*ctr) *attachWorld {
	t.Helper()
	w := &attachWorld{dockerWorld: newDockerWorld(), boxes: map[string]*ctr{}, folderOf: map[string]string{}, tryCode: "200"}
	w.up = true
	w.files["/secrets/ready"] = []byte("bitwarden")
	w.setPass(time.Now().Add(time.Hour), "")
	ids := []string{ctrID, ctrID2}
	for i, b := range boxes {
		w.boxes[ids[i]] = b
	}
	return w
}

func (w *attachWorld) setPass(exp time.Time, tag string) {
	w.files["/tokens/t/agent"] = mintPass(exp, tag)
}

func mintPass(exp time.Time, tag string) []byte {
	enc := base64.RawURLEncoding.EncodeToString
	return []byte(enc([]byte(`{}`)) + "." + enc([]byte(fmt.Sprintf(`{"exp":%d}`, exp.Unix()))) + ".sig" + tag)
}

func (w *attachWorld) Output(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	switch args[0] {
	case "inspect":
		if len(args) > 1 && args[1] == "--type" {
			ref := args[len(args)-1]
			for id, b := range w.boxes {
				if id == ref || "/"+b.name == "/"+ref || strings.HasPrefix(id, ref) {
					w.calls = append(w.calls, args)
					w.stdins = append(w.stdins, nil)
					nets := map[string]any{"bridge": map[string]any{}}
					if b.joined {
						nets[attachNW] = map[string]any{}
					}
					mounts := []any{}
					for _, m := range b.mounts {
						mounts = append(mounts, m)
					}
					return json.Marshal(map[string]any{
						"Id": id, "Name": "/" + b.name, "State": map[string]any{"Running": true},
						"Config":          map[string]any{"User": b.user, "Image": b.image, "Labels": map[string]string{}},
						"HostConfig":      map[string]any{"Privileged": b.privilege, "SecurityOpt": b.secOpt},
						"Mounts":          mounts,
						"NetworkSettings": map[string]any{"Networks": nets},
					})
				}
			}
			w.calls = append(w.calls, args)
			w.stdins = append(w.stdins, nil)
			return nil, &dockersetup.ExitError{Stderr: "No such container", Err: fmt.Errorf("exit status 1")}
		}
	case "ps":
		w.calls = append(w.calls, args)
		w.stdins = append(w.stdins, nil)
		var lines []string
		for id, f := range w.folderOf {
			lines = append(lines, id+"\t"+w.boxes[id].name+"\t"+f)
		}
		return []byte(strings.Join(lines, "\n")), nil
	case "network":
		if args[1] == "connect" {
			w.calls = append(w.calls, args)
			w.stdins = append(w.stdins, nil)
			w.boxes[args[len(args)-1]].joined = true
			return nil, nil
		}
	case "exec":
		var in []byte
		if stdin != nil {
			in, _ = io.ReadAll(stdin)
		}
		w.calls = append(w.calls, args)
		w.stdins = append(w.stdins, in)
		b := w.boxes[args[indexOf(args, "sh")-1]]
		script := args[len(args)-1]
		switch {
		case strings.Contains(script, `printf '%s\n%s\n' "$h" "$p"`):
			return []byte("/home/vscode\n/home/vscode/.bashrc\n"), nil
		case strings.Contains(script, "KEYLATCH_BLOCK"):
			b.token, b.profile = strings.TrimSpace(string(in)), true
			return nil, nil
		case strings.Contains(script, "curl"):
			if b.token == "" || !b.joined {
				return nil, &dockersetup.ExitError{Err: fmt.Errorf("exit status 7")}
			}
			return []byte(w.tryCode), nil
		default:
			if !b.profile {
				return nil, &dockersetup.ExitError{Err: fmt.Errorf("exit status 4")}
			}
			return []byte(b.token + "\n"), nil
		}
	}
	return w.dockerWorld.Output(ctx, stdin, args...)
}

func indexOf(args []string, w string) int {
	for i, a := range args {
		if a == w {
			return i
		}
	}
	return -1
}

func (w *attachWorld) Terminal(_ context.Context, args ...string) error {
	w.calls = append(w.calls, args)
	w.stdins = append(w.stdins, nil)
	w.made++
	for i, a := range args {
		if a == "--out" && i+1 < len(args) {
			w.files[args[i+1]] = mintPass(time.Now().Add(time.Hour), fmt.Sprint(w.made))
		}
	}
	return nil
}

func (w *attachWorld) pass() string { _, p := w.containerPass(); return p }

// containerPass is the pass made for a container, by the file it was written to.
func (w *attachWorld) containerPass() (file, pass string) {
	for f, v := range w.files {
		if strings.HasPrefix(f, "/tokens/t/docker-") {
			return f, string(v)
		}
	}
	return "", ""
}

func (w *attachWorld) sawCall(first string) bool {
	for _, c := range w.calls {
		if c[0] == first {
			return true
		}
	}
	return false
}

func attachFixture(t *testing.T, w *attachWorld) string {
	t.Helper()
	dockerFixture(t, w.dockerWorld)
	dockerRunner = w
	project := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(project, "main.go"), []byte("package main\n"), 0o600))
	t.Chdir(project)
	return project
}

func listing(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			b, _ := os.ReadFile(p)
			out[p] = string(b)
		}
		return nil
	}))
	return out
}

func TestSetupDevContainerRefusesAnAgentBeforeAnyDockerCall(t *testing.T) {
	for _, args := range [][]string{{"setup", "devcontainer"}, {"setup", "docker", "--agent", "box"}} {
		w := newAttachWorld(t, &ctr{name: "box"})
		attachFixture(t, w)
		t.Setenv("CLAUDECODE", "1")
		_, _, err := caRun(t, strings.NewReader(""), args...)
		require.ErrorIs(t, err, onboarding.ErrAgentSession, args)
		assert.Equal(t, exitcode.SecurityBlock, caExitCode(err))
		assert.Empty(t, w.calls, "docker was touched in an agent session")
	}
}

func TestSetupDevContainerNeedsATerminal(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "box"})
	attachFixture(t, w)
	setupDockerTerminal = func() bool { return false }
	_, _, err := caRun(t, strings.NewReader(""), "setup", "devcontainer")
	require.ErrorIs(t, err, onboarding.ErrTerminalRequired)
	assert.Empty(t, w.calls)
}

func TestSetupDevContainerFinishesAfterARequestFromInsideAndChangesNoProjectFile(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "my-app-dev", user: "vscode"})
	project := attachFixture(t, w)
	w.folderOf[ctrID] = project
	before := listing(t, project)

	out, _, err := caRun(t, strings.NewReader(""), "setup", "devcontainer")
	require.NoError(t, err, out)
	order := []string{
		`ok  Found the dev container for "` + filepath.Base(project) + `"`,
		"ok  Connected it to Keylatch", "ok  A test request from inside the container worked",
		"Finished. Open a new terminal in the container.", "After you rebuild the container, run this command again.",
		"This container has a pass of its own.", "while it is used, for up to 30 days", "It ends after an hour unused",
	}
	at := 0
	for _, s := range order {
		i := strings.Index(out[at:], s)
		require.GreaterOrEqual(t, i, 0, "%q is missing or out of order in:\n%s", s, out)
		at += i
	}
	assert.Equal(t, before, listing(t, project), "the project changed")
	assert.True(t, w.boxes[ctrID].joined)
	assert.Equal(t, w.pass(), w.boxes[ctrID].token)
	assert.NotContains(t, out, "Choose")

	for i, c := range w.calls {
		assert.NotContains(t, strings.Join(c, " "), w.pass(), "the pass is in an argument")
		if c[0] == "exec" || (c[0] == "network" && c[1] == "connect") {
			assert.Contains(t, c, ctrID, "not aimed at the exact id")
		}
		if c[0] == "exec" && strings.Contains(c[len(c)-1], "KEYLATCH_BLOCK") {
			assert.Equal(t, w.pass()+"\n", string(w.stdins[i]))
			assert.Contains(t, c, "--user")
			assert.Contains(t, c, "vscode")
		}
	}
	for p, b := range listing(t, os.Getenv("KEYLATCH_CONFIG_DIR")) {
		assert.NotContains(t, b, w.pass(), p)
	}
}

func TestSetupDevContainerAfterARebuildAsksNothingWhileThePassIsValid(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "app"})
	project := attachFixture(t, w)
	w.folderOf[ctrID] = project
	_, _, err := caRun(t, strings.NewReader(""), "setup", "devcontainer")
	require.NoError(t, err)

	// A rebuild gives a new container with nothing in it.
	delete(w.boxes, ctrID)
	delete(w.folderOf, ctrID)
	w.boxes[ctrID2] = &ctr{name: "app-rebuilt"}
	w.folderOf[ctrID2] = project
	pass := w.pass()
	before := len(w.calls)

	out, _, err := caRun(t, strings.NewReader(""), "setup", "devcontainer")
	require.NoError(t, err, out)
	assert.Contains(t, out, "Finished.")
	assert.NotContains(t, out, "Choose")
	assert.NotContains(t, out, "Let this container")
	assert.Equal(t, pass, w.pass(), "a live pass is reused")
	assert.Equal(t, pass, w.boxes[ctrID2].token)
	for _, c := range w.calls[before:] {
		assert.NotContains(t, strings.Join(c, " "), "token create")
	}

	// Run again with nothing changed: nothing is written.
	before = len(w.calls)
	_, _, err = caRun(t, strings.NewReader(""), "setup", "devcontainer")
	require.NoError(t, err)
	for _, c := range w.calls[before:] {
		assert.NotContains(t, strings.Join(c, " "), "network connect")
		if c[0] == "exec" {
			assert.NotContains(t, c[len(c)-1], "KEYLATCH_BLOCK", "rewrote a container that is already connected")
		}
	}
}

func TestSetupDevContainerMakesANewPassWhenTheOldOneHasExpired(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "app"})
	project := attachFixture(t, w)
	w.folderOf[ctrID] = project
	out, _, err := caRun(t, strings.NewReader(""), "setup", "devcontainer")
	require.NoError(t, err, out)
	assert.Contains(t, out, "Let this container use OpenRouter for up to 30 days while it uses it?")
	file, first := w.containerPass()
	assert.Contains(t, file, "/tokens/t/docker-", "the pass is the container's own, not the shared one")
	assert.NotContains(t, file, "docker-agents")
	assert.True(t, w.ran("token", "create"))

	w.files[file] = mintPass(time.Now().Add(-time.Minute), "old")
	out, _, err = caRun(t, strings.NewReader(""), "setup", "devcontainer")
	require.NoError(t, err, out)
	assert.Contains(t, out, "Let this container use OpenRouter for up to 30 days while it uses it?")
	assert.NotEqual(t, first, w.pass())
	assert.Equal(t, w.pass(), w.boxes[ctrID].token, "the new pass replaced the old one in the container")
}

func TestTwoContainersGetTwoPasses(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "one"}, &ctr{name: "two"})
	attachFixture(t, w)
	for _, name := range []string{"one", "two"} {
		_, _, err := caRun(t, strings.NewReader(""), "setup", "docker", "--agent", name)
		require.NoError(t, err)
	}
	var passes []string
	for f, v := range w.files {
		if strings.HasPrefix(f, "/tokens/t/docker-") {
			passes = append(passes, string(v))
		}
	}
	require.Len(t, passes, 2)
	assert.NotEqual(t, passes[0], passes[1])
	assert.NotEqual(t, w.boxes[ctrID].token, w.boxes[ctrID2].token)
}

func TestSetupDevContainerRefusesAContainerThatControlsDocker(t *testing.T) {
	for name, b := range map[string]*ctr{
		"socket": {name: "app", mounts: []map[string]string{{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}}},
		"priv":   {name: "app", privilege: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAttachWorld(t, b)
			project := attachFixture(t, w)
			w.folderOf[ctrID] = project
			out, _, err := caRun(t, strings.NewReader(""), "setup", "devcontainer")
			require.Error(t, err)
			assert.Equal(t, exitcode.OperationFailed, caExitCode(err))
			assert.Contains(t, out, "!!  This container controls Docker, so Keylatch cannot protect your keys from it.")
			assert.NotContains(t, out, "Finished")
			assert.False(t, w.sawCall("network"), "joined a container it refused")
			assert.False(t, w.sawCall("exec"), "ran something in a container it refused")
			assert.False(t, w.ran("token", "create"))
		})
	}
}

func TestSetupDevContainerSaysWhenThereIsNoDevContainer(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "app"})
	attachFixture(t, w)
	out, _, err := caRun(t, strings.NewReader(""), "setup", "devcontainer")
	require.Error(t, err)
	assert.Contains(t, out, "!!  "+onboarding.ErrDevContainerNone.Message)
	assert.Contains(t, out, "Next: keylatch setup devcontainer")
}

func TestSetupDevContainerAsksWhichOneWhenThereAreSeveral(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "first"}, &ctr{name: "second"})
	project := attachFixture(t, w)
	w.folderOf[ctrID], w.folderOf[ctrID2] = project, project
	out, _, err := caRun(t, strings.NewReader("2\n"), "setup", "devcontainer")
	require.NoError(t, err, out)
	assert.Contains(t, out, "More than one dev container is running for this folder. Which one?")
	assert.True(t, w.boxes[ctrID].joined != w.boxes[ctrID2].joined, "exactly one is connected")
}

func TestSetupDockerAgentConnectsTheNamedContainer(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "my-agent"})
	attachFixture(t, w)
	out, _, err := caRun(t, strings.NewReader(""), "setup", "docker", "--agent", "my-agent")
	require.NoError(t, err, out)
	assert.Contains(t, out, `Found the container "my-agent"`)
	assert.Contains(t, out, "Finished.")
	assert.True(t, w.boxes[ctrID].joined)

	w.tryCode = "401"
	w.boxes[ctrID].joined, w.boxes[ctrID].profile = false, false
	out, _, err = caRun(t, strings.NewReader(""), "setup", "docker", "--agent", "my-agent")
	require.Error(t, err)
	assert.Contains(t, out, "Saved, not tested yet.")
	assert.Contains(t, out, "Next: keylatch setup docker --agent my-agent")
	assert.NotContains(t, out, "Finished")
}

func TestSetupDockerAgentRefusesANameDockerCouldReadAsAnOption(t *testing.T) {
	for _, name := range []string{"", "--privileged", "-v", "a b"} {
		w := newAttachWorld(t, &ctr{name: "box"})
		attachFixture(t, w)
		_, _, err := caRun(t, strings.NewReader(""), "setup", "docker", "--agent="+name)
		require.Error(t, err, name)
		assert.False(t, w.sawCall("exec") || w.sawCall("network"), name)
		assert.False(t, w.sawCall("inspect") && name != "", "%q reached docker inspect", name)
	}
}

func TestSetupDevContainerStaysWithinItsUsabilityBudget(t *testing.T) {
	raw, err := os.ReadFile("../onboarding/budget.json")
	require.NoError(t, err)
	var doc struct {
		Paths map[string]struct {
			Decisions    int            `json:"decisions"`
			HiddenPastes map[string]int `json:"hidden_pastes"`
		} `json:"paths"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	row, ok := doc.Paths[string(onboarding.PathDevContainer)]
	require.True(t, ok)

	w := newAttachWorld(t, &ctr{name: "first"}, &ctr{name: "second"})
	project := attachFixture(t, w)
	w.folderOf[ctrID], w.folderOf[ctrID2] = project, project
	w.setPass(time.Now().Add(-time.Minute), "")
	st, err := dockerStack(w)
	require.NoError(t, err)
	st.Docker = w
	screen := &countingScreen{choice: "second"}
	at := &dockersetup.Attach{Stack: st, Folder: project, Next: "keylatch setup devcontainer"}
	res := onboarding.Run(context.Background(), attachPlan(at, st, screen, io.Discard), screen)
	require.Equal(t, onboarding.StateFinished, res.State, "%+v", res.Failed)
	assert.LessOrEqual(t, screen.asks, row.Decisions)
	assert.Zero(t, screen.secrets)
	assert.Empty(t, row.HiddenPastes)
}

func TestSetupDockerFinishNamesTheAgentCommand(t *testing.T) {
	w := newDockerWorld()
	dockerFixture(t, w, "BW-ID", "BW-SECRET", "BW-PASSWORD", "OR-KEY")
	out, _, err := caRun(t, strings.NewReader("2\n"), "setup", "docker")
	require.NoError(t, err, out)
	assert.Contains(t, out, "To connect an agent's container, run:\n  keylatch setup docker --agent <container>\n")
	assert.True(t, bytes.Contains([]byte(out), []byte("keylatch setup devcontainer")))
}

func TestSetupDevContainerShowsWhichContainerItFound(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "my-app-dev", image: "mcr.microsoft.com/devcontainers/go:1"})
	project := attachFixture(t, w)
	w.folderOf[ctrID] = project
	out, _, err := caRun(t, strings.NewReader(""), "setup", "devcontainer")
	require.NoError(t, err, out)
	assert.Contains(t, out, `container "my-app-dev", image "mcr.microsoft.com/devcontainers/go:1", id cccccccccccc`)
}

func TestSetupDevContainerAsksBeforeUsingTheContainerOfAnotherFolder(t *testing.T) {
	for answer, connected := range map[string]bool{"yes\n": true, "no\n": false} {
		w := newAttachWorld(t, &ctr{name: "app"})
		project := attachFixture(t, w)
		w.folderOf[ctrID] = filepath.Dir(project)
		out, _, err := caRun(t, strings.NewReader(answer), "setup", "devcontainer")
		assert.Contains(t, out, "belongs to the folder "+filepath.Dir(project))
		assert.Equal(t, connected, w.boxes[ctrID].joined, out)
		if connected {
			require.NoError(t, err, out)
		} else {
			require.Error(t, err)
			assert.Contains(t, out, onboarding.ErrContainerDeclined.Message)
			assert.False(t, w.ran("token", "create"), "a pass was made for a container the person declined")
			assert.False(t, w.sawCall("exec"))
		}
	}
}

func TestSetupDevContainerAsksBeforeConnectingAContainerWithItsSafetyChecksOff(t *testing.T) {
	for answer, connected := range map[string]bool{"yes\n": true, "\n": false} {
		w := newAttachWorld(t, &ctr{name: "app", secOpt: []string{"seccomp=unconfined"}})
		project := attachFixture(t, w)
		w.folderOf[ctrID] = project
		out, _, err := caRun(t, strings.NewReader(answer), "setup", "devcontainer")
		assert.Contains(t, out, "Docker's safety checks are turned off for this container (seccomp)")
		assert.Equal(t, connected, w.boxes[ctrID].joined, out)
		if !connected {
			require.Error(t, err)
			assert.False(t, w.ran("token", "create"))
			assert.False(t, w.sawCall("exec"))
		} else {
			require.NoError(t, err, out)
		}
	}
}

func TestSetupDevContainerRefusesAContainerThatMountsKeylatchsState(t *testing.T) {
	cfg := t.TempDir()
	for name, src := range map[string]string{"the state": cfg, "above it": filepath.Dir(cfg), "below it": filepath.Join(cfg, "docker")} {
		w := newAttachWorld(t, &ctr{name: "app", mounts: []map[string]string{{"Type": "bind", "Source": src, "Destination": "/mnt/x"}}})
		attachFixture(t, w)
		dockerOS = runtime.GOOS // the folders are real ones of this computer
		t.Setenv("KEYLATCH_CONFIG_DIR", cfg)
		_, _, err := caRun(t, strings.NewReader(""), "setup", "docker", "--agent", "app")
		require.Error(t, err, name)
		assert.False(t, w.sawCall("exec"), name)
		assert.False(t, w.sawCall("network"), name)
	}
}

func TestSetupDevContainerBudgetHoldsWithEveryQuestionAsked(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "app", secOpt: []string{"seccomp=unconfined"}})
	project := attachFixture(t, w)
	w.folderOf[ctrID] = filepath.Dir(project)
	st, err := dockerStack(w)
	require.NoError(t, err)
	st.Docker = w
	screen := &countingScreen{choice: "yes"}
	at := &dockersetup.Attach{Stack: st, Folder: project, Next: "keylatch setup devcontainer"}
	res := onboarding.Run(context.Background(), attachPlan(at, st, screen, io.Discard), screen)
	require.Equal(t, onboarding.StateFinished, res.State, "%+v", res.Failed)
	// The folder, the safety checks, and the "yes" for the pass that Docker asks.
	assert.Equal(t, 2, screen.asks)
	assert.Zero(t, screen.secrets)
}

// winWorld is a docker whose program is outside Program Files, on Windows.
type winWorld struct{ *attachWorld }

func (winWorld) Path() string { return `C:\Users\Me\bin\docker.exe` }

func TestNothingRunsBeforeADockerExeOutsideProgramFilesIsConfirmed(t *testing.T) {
	for _, args := range [][]string{{"setup", "docker"}, {"setup", "docker", "--agent", "app"}, {"setup", "devcontainer"}} {
		for _, answer := range []string{"no\n", "\n", ""} {
			w := newAttachWorld(t, &ctr{name: "app"})
			attachFixture(t, w)
			dockerRunner, dockerOS = winWorld{w}, "windows"
			t.Cleanup(func() { dockerOS = "" })
			out, _, err := caRun(t, strings.NewReader(answer), args...)
			require.Error(t, err, args)
			assert.Empty(t, w.calls, "%v: docker ran before the program was confirmed (answer %q): %v", args, answer, w.calls)
			assert.Contains(t, out, "Type \"yes\" if that is yours")
			if answer == "no\n" {
				assert.Contains(t, out, "Confirm that it is yours")
			}
			_, statErr := os.Stat(os.Getenv("KEYLATCH_CONFIG_DIR") + "/docker/confirmed-program")
			assert.Error(t, statErr, "an answer of no was remembered")
		}
	}
}

func TestADockerExeThatWasConfirmedIsRunAndRemembered(t *testing.T) {
	w := newAttachWorld(t, &ctr{name: "app"})
	attachFixture(t, w)
	dockerRunner, dockerOS = winWorld{w}, "windows"
	t.Cleanup(func() { dockerOS = "" })
	out, _, err := caRun(t, strings.NewReader("yes\n"), "setup", "docker", "--agent", "app")
	require.NoError(t, err, out)
	question := strings.Index(out, "Type \"yes\" if that is yours")
	require.GreaterOrEqual(t, question, 0)
	assert.Less(t, question, strings.Index(out, "Found the container"))
	assert.NotEmpty(t, w.calls)

	before := len(w.calls)
	out, _, err = caRun(t, strings.NewReader(""), "setup", "docker", "--agent", "app")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "if that is yours", "a remembered program asked again")
	assert.Greater(t, len(w.calls), before)
}
