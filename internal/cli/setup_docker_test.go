package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/dockersetup"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/onboarding"
)

// dockerWorld stands in for a computer with Docker: it keeps the volumes' files
// and the state of the gateway container, and answers docker commands from them.
type dockerWorld struct {
	calls     [][]string
	stdins    [][]byte
	files     map[string][]byte
	connected bool
	up        bool
	probe     string
	noDocker  bool
}

func newDockerWorld() *dockerWorld { return &dockerWorld{files: map[string][]byte{}, probe: "200"} }

func (w *dockerWorld) Output(_ context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	var in []byte
	if stdin != nil {
		in, _ = io.ReadAll(stdin)
	}
	w.calls = append(w.calls, args)
	w.stdins = append(w.stdins, in)
	line := " " + strings.Join(args, " ") + " "
	has := func(s string) bool { return strings.Contains(line, " "+s+" ") }
	switch {
	case w.noDocker:
		return nil, &dockersetup.ExitError{Err: fmt.Errorf("docker: %w", exec.ErrNotFound)}
	case args[0] == "version":
		return []byte("1.44\n"), nil
	case args[0] == "compose" && args[1] == "version":
		return []byte("2.30.0\n"), nil
	case args[0] == "cp" && args[1] == "-":
		r := tar.NewReader(bytes.NewReader(in))
		mount := args[2][strings.Index(args[2], ":")+1:]
		for {
			h, err := r.Next()
			if err != nil {
				return nil, nil
			}
			if h.Typeflag == tar.TypeReg {
				w.files[mount+"/"+h.Name], _ = io.ReadAll(r)
			}
		}
	case args[0] == "cp":
		data, ok := w.files[args[1][strings.Index(args[1], ":")+1:]]
		if !ok {
			return nil, errors.New("no such file")
		}
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		tw.WriteHeader(&tar.Header{Name: "f", Mode: 0o400, Size: int64(len(data))})
		tw.Write(data)
		tw.Close()
		return b.Bytes(), nil
	case args[0] == "compose" && has("ps"):
		if w.up {
			return []byte("cid\n"), nil
		}
		return nil, nil
	case args[0] == "compose" && has("up"):
		w.up = true
	case args[0] == "compose" && has("list"):
		if w.connected {
			return []byte(`[{"name":"openrouter"}]`), nil
		}
		return []byte("[]"), nil
	case args[0] == "compose" && has("add"):
		w.connected = true
	case args[0] == "inspect" && strings.Contains(line, "Health.Status"):
		return []byte("healthy\n"), nil
	case args[0] == "inspect":
		return []byte(fmt.Sprint(w.up) + "\n"), nil
	case args[0] == "run":
		return []byte(w.probe), nil
	}
	return nil, nil
}

func (w *dockerWorld) Terminal(_ context.Context, args ...string) error {
	w.calls = append(w.calls, args)
	exp := time.Now().Add(time.Hour).Unix()
	enc := base64.RawURLEncoding.EncodeToString
	w.files["/tokens/t/agent"] = []byte(enc([]byte(`{}`)) + "." + enc([]byte(fmt.Sprintf(`{"exp":%d}`, exp))) + ".sig")
	return nil
}

func (w *dockerWorld) ran(words ...string) bool {
	for _, c := range w.calls {
		if strings.Contains(" "+strings.Join(c, " ")+" ", " "+strings.Join(words, " ")+" ") {
			return true
		}
	}
	return false
}

// dockerFixture isolates the command: a fake docker, a terminal that types the
// given answers, and a config directory of its own.
func dockerFixture(t *testing.T, w *dockerWorld, secrets ...string) {
	t.Helper()
	cdIsolate(t)
	t.Setenv("DOCKER_HOST", "")
	prevRunner, prevTTY, prevHidden := dockerRunner, setupDockerTerminal, promptHiddenFn
	t.Cleanup(func() { dockerRunner, setupDockerTerminal, promptHiddenFn = prevRunner, prevTTY, prevHidden })
	dockerRunner, setupDockerTerminal = w, func() bool { return true }
	promptHiddenFn = func() ([]byte, error) {
		if len(secrets) == 0 {
			t.Fatal("asked for a secret it should not need")
		}
		v := secrets[0]
		secrets = secrets[1:]
		return []byte(v), nil
	}
}

func TestSetupDockerRefusesAnAgentBeforeAnythingStarts(t *testing.T) {
	w := newDockerWorld()
	dockerFixture(t, w)
	t.Setenv("CLAUDECODE", "1")
	_, _, err := caRun(t, strings.NewReader(""), "setup", "docker")
	require.ErrorIs(t, err, onboarding.ErrAgentSession)
	assert.Equal(t, exitcode.SecurityBlock, caExitCode(err))
	assert.Empty(t, w.calls, "docker was touched in an agent session")
}

func TestSetupDockerNeedsATerminal(t *testing.T) {
	w := newDockerWorld()
	dockerFixture(t, w)
	setupDockerTerminal = func() bool { return false }
	_, _, err := caRun(t, strings.NewReader(""), "setup", "docker")
	require.ErrorIs(t, err, onboarding.ErrTerminalRequired)
	assert.Empty(t, w.calls)
}

func TestSetupDockerFinishesAfterARealRequestAndAsksNothingTheSecondTime(t *testing.T) {
	w := newDockerWorld()
	dockerFixture(t, w, "BW-ID", "BW-SECRET", "BW-PASSWORD", "OR-KEY")
	out, _, err := caRun(t, strings.NewReader("2\n"), "setup", "docker")
	require.NoError(t, err, out)

	order := []string{
		"Keylatch will run in Docker", "ok  Docker is running", "ok  Keylatch is downloaded",
		"1 of 3  Where do you keep your keys?", "2 of 3  Which service should your agents use? openrouter",
		"ok  Keylatch is running", "3 of 3  Let agents in Docker use OpenRouter for 1 hour?",
		"ok  A test request to OpenRouter worked", "Finished.",
	}
	at := 0
	for _, s := range order {
		i := strings.Index(out[at:], s)
		require.GreaterOrEqual(t, i, 0, "%q is missing or out of order in:\n%s", s, out)
		at += i
	}
	for _, secret := range []string{"BW-ID", "BW-SECRET", "BW-PASSWORD", "OR-KEY"} {
		assert.NotContains(t, out, secret)
		for i, c := range w.calls {
			assert.NotContains(t, strings.Join(c, " "), secret, "a secret is in the arguments")
			_ = i
		}
	}
	assert.NotContains(t, out, "--agent", "the screen names a command that does not exist yet")
	assert.True(t, bytes.Contains(w.stdins[indexOfCall(t, w, "add")], []byte("OR-KEY")), "the key must travel on standard input")

	before := len(w.calls)
	out, _, err = caRun(t, strings.NewReader(""), "setup", "docker")
	require.NoError(t, err, out)
	assert.Contains(t, out, "Finished.")
	assert.NotContains(t, out, "Choose")
	for _, c := range w.calls[before:] {
		line := strings.Join(c, " ")
		assert.NotContains(t, line, " add ")
		assert.NotContains(t, line, "token create")
		assert.NotContains(t, line, " setup ")
	}
}

func indexOfCall(t *testing.T, w *dockerWorld, word string) int {
	t.Helper()
	for i, c := range w.calls {
		for _, a := range c {
			if a == word {
				return i
			}
		}
	}
	t.Fatalf("no call with %q", word)
	return -1
}

func TestSetupDockerSaysSavedWhenTheRequestFails(t *testing.T) {
	w := newDockerWorld()
	w.probe = "401"
	dockerFixture(t, w, "OP-TOKEN", "OR-KEY")
	out, _, err := caRun(t, strings.NewReader("1\n"), "setup", "docker")
	require.Error(t, err)
	assert.Equal(t, exitcode.OperationFailed, caExitCode(err))
	assert.Contains(t, out, "Saved, not tested yet.")
	assert.Contains(t, out, "!!  "+onboarding.ErrDockerTryFailed.Message)
	assert.Contains(t, out, "Next: keylatch setup docker")
	assert.NotContains(t, out, "Finished")
	assert.NotContains(t, out, "ok  A test request")
	assert.True(t, w.ran("--vault", "1password"))
}

func TestSetupDockerStopsAtTheFirstFailureWithOneNextStep(t *testing.T) {
	w := newDockerWorld()
	w.noDocker = true
	dockerFixture(t, w)
	out, _, err := caRun(t, strings.NewReader(""), "setup", "docker")
	require.Error(t, err)
	assert.Contains(t, out, "!!  Docker is not installed")
	assert.Contains(t, out, "Next: keylatch setup docker")
	assert.NotContains(t, out, "Saved")
	assert.False(t, w.ran("cp", "-"))
	assert.Equal(t, "version", w.calls[len(w.calls)-1][0], "nothing runs after Docker is found missing")
}

func TestSetupDockerRefusesARemoteDockerBeforeAskingForAnything(t *testing.T) {
	for _, host := range []string{"tcp://10.0.0.5:2375", "ssh://me@box"} {
		w := newDockerWorld()
		dockerFixture(t, w)
		t.Setenv("DOCKER_HOST", host)
		out, _, err := caRun(t, strings.NewReader("2\n"), "setup", "docker")
		require.ErrorIs(t, err, onboarding.ErrDockerRemote)
		assert.NotContains(t, out, "Where do you keep your keys")
		assert.False(t, w.ran("cp", "-"), "something was copied to a remote Docker")
	}
}

func TestSetupDockerShowsTheImageAndTheDockerBeforeTheFirstSecret(t *testing.T) {
	w := newDockerWorld()
	dockerFixture(t, w, "BW-ID", "BW-SECRET", "BW-PASSWORD", "OR-KEY")
	t.Setenv("DOCKER_HOST", "unix:///run/user/1000/podman/podman.sock")
	out, _, err := caRun(t, strings.NewReader("2\n"), "setup", "docker")
	require.NoError(t, err, out)
	image := strings.Index(out, "Image: ghcr.io/keylatch/keylatch:")
	host := strings.Index(out, "Docker at: unix:///run/user/1000/podman/podman.sock")
	ask := strings.Index(out, "Where do you keep your keys")
	require.True(t, image >= 0 && host >= 0 && ask >= 0, out)
	assert.Less(t, image, ask)
	assert.Less(t, host, ask)
	assert.Contains(t, out, "not pinned")
}

func TestSetupDockerRefusesAnOverrideFileBeforeAskingForAnything(t *testing.T) {
	w := newDockerWorld()
	dockerFixture(t, w)
	dir := os.Getenv("KEYLATCH_CONFIG_DIR") + "/docker"
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(dir+"/compose.override.yaml", []byte("services: {}"), 0o600))
	out, _, err := caRun(t, strings.NewReader("2\n"), "setup", "docker")
	require.ErrorIs(t, err, onboarding.ErrDockerOverride)
	assert.Contains(t, err.Error(), dir+"/compose.override.yaml")
	assert.NotContains(t, out, "Where do you keep your keys")
	assert.False(t, w.ran("cp", "-"))
}

func TestSetupDockerWritesNothingSecretUnderTheConfigDirectory(t *testing.T) {
	w := newDockerWorld()
	dockerFixture(t, w, "BW-ID", "BW-SECRET", "BW-PASSWORD", "OR-KEY")
	dir := os.Getenv("KEYLATCH_CONFIG_DIR")
	_, _, err := caRun(t, strings.NewReader("2\n"), "setup", "docker")
	require.NoError(t, err)
	entries, err := os.ReadDir(dir + "/docker")
	require.NoError(t, err)
	for _, e := range entries {
		b, err := os.ReadFile(dir + "/docker/" + e.Name())
		require.NoError(t, err)
		for _, secret := range []string{"BW-ID", "BW-SECRET", "BW-PASSWORD", "OR-KEY"} {
			assert.NotContains(t, string(b), secret, e.Name())
		}
	}
}

// countingScreen answers every question the plan asks and counts them.
type countingScreen struct {
	choice        string
	asks, secrets int
}

func (s *countingScreen) Progress(onboarding.Mark, string) {}

func (s *countingScreen) Ask(context.Context, string, []string) (string, error) {
	s.asks++
	return s.choice, nil
}

func (s *countingScreen) Secret(context.Context, string) (string, error) {
	s.secrets++
	return "value", nil
}

func TestSetupDockerStaysWithinItsUsabilityBudget(t *testing.T) {
	raw, err := os.ReadFile("../onboarding/budget.json")
	require.NoError(t, err)
	var doc struct {
		Paths map[string]struct {
			Decisions    int            `json:"decisions"`
			HiddenPastes map[string]int `json:"hidden_pastes"`
		} `json:"paths"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	row, ok := doc.Paths["docker"]
	require.True(t, ok, "no budget row for the docker path")

	for choice, vault := range map[string]string{"1Password": "1password", "Bitwarden": "bitwarden"} {
		w := newDockerWorld()
		dockerFixture(t, w)
		st, err := dockerStack()
		require.NoError(t, err)
		st.Docker = w
		screen := &countingScreen{choice: choice}
		res := onboarding.Run(context.Background(), dockerPlan(st, io.Discard), screen)
		require.Equal(t, onboarding.StateFinished, res.State, "%s: %+v", vault, res.Failed)
		assert.LessOrEqual(t, screen.asks, row.Decisions, vault)
		assert.Equal(t, row.HiddenPastes[vault], screen.secrets, vault)
	}
}
