package dockersetup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/onboarding"
)

// fakeDocker answers docker commands from a script and records every call.
type fakeDocker struct {
	calls []call
	// on returns the answer for a call. Nil answers every call with success and no output.
	on func(args []string, stdin []byte) ([]byte, error)
}

type call struct {
	args  []string
	stdin []byte
}

func (f *fakeDocker) Output(_ context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	var in []byte
	if stdin != nil {
		in, _ = io.ReadAll(stdin)
	}
	f.calls = append(f.calls, call{args, in})
	if f.on == nil {
		return nil, nil
	}
	return f.on(args, in)
}

func (f *fakeDocker) Terminal(_ context.Context, args ...string) error {
	f.calls = append(f.calls, call{args: args})
	if f.on == nil {
		return nil
	}
	_, err := f.on(args, nil)
	return err
}

func (f *fakeDocker) has(words ...string) bool {
	for _, c := range f.calls {
		if strings.Contains(" "+strings.Join(c.args, " ")+" ", " "+strings.Join(words, " ")+" ") {
			return true
		}
	}
	return false
}

func (f *fakeDocker) find(first string) *call {
	for i, c := range f.calls {
		if len(c.args) > 0 && c.args[0] == first {
			return &f.calls[i]
		}
	}
	return nil
}

func contains(args []string, w string) bool {
	for _, a := range args {
		if a == w {
			return true
		}
	}
	return false
}

func newStack(t *testing.T, f *fakeDocker) *Stack {
	t.Helper()
	return &Stack{
		Dir: filepath.Join(t.TempDir(), "docker"), Project: "keylatch-test", Image: "keylatch:test",
		Docker: f, Addrs: func() ([]netip.Prefix, error) { return nil, nil },
		Now: func() time.Time { return time.Unix(1_000_000, 0) },
	}
}

func tarOf(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o400, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	w.Close()
	return b.Bytes()
}

func jwt(exp int64) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(fmt.Sprintf(`{"exp":%d}`, exp))) + ".sig"
}

func readTar(t *testing.T, b []byte) map[string]*tar.Header {
	t.Helper()
	out := map[string]*tar.Header{}
	r := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := r.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = h
	}
}

func TestPreflight(t *testing.T) {
	version := func(api, compose string, engineErr error) *fakeDocker {
		return &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
			if args[0] == "version" {
				return []byte(api + "\n"), engineErr
			}
			return []byte(compose + "\n"), nil
		}}
	}
	for _, tc := range []struct {
		name string
		f    *fakeDocker
		want *onboarding.NextStepError
	}{
		{"fine", version("1.44", "v2.20.2", nil), nil},
		{"newer", version("1.47", "5.5.1", nil), nil},
		{"missing", version("", "", &ExitError{Err: exec.ErrNotFound}), onboarding.ErrDockerMissing},
		{"stopped", version("", "", &ExitError{Stderr: "Cannot connect to the Docker daemon", Err: errors.New("exit 1")}), onboarding.ErrDockerStopped},
		{"old engine", version("1.43", "v2.24.0", nil), onboarding.ErrDockerOld},
		{"old compose", version("1.45", "v2.20.1", nil), onboarding.ErrDockerOld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := newStack(t, tc.f).Preflight(context.Background())
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestAtLeast(t *testing.T) {
	for v, want := range map[string]bool{"2.20.2": true, "v2.20.1": false, "2.21": true, "3.0.0": true, "2.19.9": false, "x": false, "": false} {
		if got := atLeast(v, 2, 20, 2); got != want {
			t.Errorf("atLeast(%q) = %v", v, got)
		}
	}
}

func dockerNetworks(subnets ...string) func([]string, []byte) ([]byte, error) {
	return func(args []string, _ []byte) ([]byte, error) {
		switch {
		case args[0] == "network" && args[1] == "ls":
			return []byte("a\nb\n"), nil
		case args[0] == "network" && args[1] == "inspect" && len(args) > 3:
			return []byte(strings.Join(subnets, " ") + " "), nil
		}
		return nil, nil
	}
}

func TestChooseSubnet(t *testing.T) {
	f := &fakeDocker{on: dockerNetworks("172.30.0.0/24", "172.30.2.0/23")}
	s := newStack(t, f)
	s.Addrs = func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("172.30.1.0/24")}, nil }
	got, err := s.chooseSubnet(context.Background())
	if err != nil || got.String() != "172.30.4.0/24" {
		t.Fatalf("subnet = %v, %v", got, err)
	}
}

func TestChooseSubnetKeepsTheOneInUse(t *testing.T) {
	s := newStack(t, &fakeDocker{})
	os.MkdirAll(s.Dir, 0o700)
	os.WriteFile(filepath.Join(s.Dir, ".env"), []byte("KEYLATCH_SUBNET=172.31.9.0/24\n"), 0o600)
	got, err := s.chooseSubnet(context.Background())
	if err != nil || got.String() != "172.31.9.0/24" {
		t.Fatalf("subnet = %v, %v", got, err)
	}
}

func TestChooseSubnetMovesWhenTheOldOneIsTaken(t *testing.T) {
	f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		if args[0] == "network" && args[1] == "inspect" && args[2] == "keylatch-test_agents" {
			return nil, errors.New("no such network")
		}
		return dockerNetworks("172.31.9.0/24")(args, nil)
	}}
	s := newStack(t, f)
	os.MkdirAll(s.Dir, 0o700)
	os.WriteFile(filepath.Join(s.Dir, ".env"), []byte("KEYLATCH_SUBNET=172.31.9.0/24\n"), 0o600)
	got, err := s.chooseSubnet(context.Background())
	if err != nil || got.String() != "172.30.0.0/24" {
		t.Fatalf("subnet = %v, %v", got, err)
	}
}

func TestChooseSubnetNoneFree(t *testing.T) {
	f := &fakeDocker{on: dockerNetworks("172.30.0.0/15")}
	if _, err := newStack(t, f).chooseSubnet(context.Background()); !errors.Is(err, onboarding.ErrDockerNetwork) {
		t.Fatalf("err = %v", err)
	}
}

// noSecretIn fails when a canary is in any argument of any call.
func noSecretIn(t *testing.T, f *fakeDocker, secrets ...string) {
	t.Helper()
	for _, c := range f.calls {
		for _, a := range c.args {
			for _, s := range secrets {
				if strings.Contains(a, s) {
					t.Fatalf("a secret is in the arguments: %v", c.args)
				}
			}
		}
	}
}

// noSecretOnDisk fails when a canary is in any file under dir.
func noSecretOnDisk(t *testing.T, dir string, secrets ...string) {
	t.Helper()
	filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if d == nil || d.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, s := range secrets {
			if bytes.Contains(b, []byte(s)) {
				t.Fatalf("a secret is in %s", p)
			}
		}
		return nil
	})
}

func TestStoreLoginKeepsSecretsOutOfArgumentsAndOffTheDisk(t *testing.T) {
	f := &fakeDocker{on: dockerNetworks()}
	s := newStack(t, f)
	login := map[string][]byte{"bw_clientid": []byte("CANARY-ID"), "bw_clientsecret": []byte("CANARY-SECRET"), "bw_password": []byte("CANARY-PW")}
	if err := s.StoreLogin(context.Background(), Bitwarden, login); err != nil {
		t.Fatal(err)
	}
	noSecretIn(t, f, "CANARY")
	noSecretOnDisk(t, s.Dir, "CANARY")
	var seeded map[string]*tar.Header
	for _, c := range f.calls {
		if c.args[0] == "cp" && c.args[1] == "-" && bytes.Contains(c.stdin, []byte("CANARY-PW")) {
			seeded = readTar(t, c.stdin)
		}
	}
	if seeded == nil {
		t.Fatal("the login was not copied in")
	}
	for _, name := range []string{"bw_clientid", "bw_clientsecret", "bw_password", "keylatch_age_identity"} {
		h := seeded[name]
		if h == nil || h.Uid != 65532 || h.Gid != 65532 || h.Mode != 0o400 {
			t.Errorf("%s: %+v", name, h)
		}
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "compose.yaml")); err != nil {
		t.Error(err)
	}
	values, _ := os.ReadFile(filepath.Join(s.Dir, ".env"))
	for _, want := range []string{"KEYLATCH_PROJECT=keylatch-test", "KEYLATCH_IMAGE=keylatch:test", "KEYLATCH_SUBNET=172.30.0.0/24", "KEYLATCH_GATEWAY_IP=172.30.0.2"} {
		if !strings.Contains(string(values), want) {
			t.Errorf("the values file lacks %s:\n%s", want, values)
		}
	}
	if !f.has("run", "--rm", "--no-deps", "-T", "keylatch", "setup", "--vault", "bitwarden", "--broker=no", "--yes") {
		t.Fatalf("setup did not run: %v", f.calls)
	}
}

func TestStoreLoginMarksOnlyALoginThatWorked(t *testing.T) {
	f := &fakeDocker{on: func(args []string, in []byte) ([]byte, error) {
		if contains(args, "setup") {
			return nil, &ExitError{Stderr: "bad login", Err: errors.New("exit 1")}
		}
		return dockerNetworks()(args, in)
	}}
	s := newStack(t, f)
	err := s.StoreLogin(context.Background(), OnePass, map[string][]byte{"op_service_account_token": []byte("CANARY")})
	if !errors.Is(err, onboarding.ErrDockerVaultLogin) {
		t.Fatalf("err = %v", err)
	}
	for _, c := range f.calls {
		if c.args[0] == "cp" && c.args[1] == "-" && bytes.Contains(c.stdin, []byte(readyFile)) {
			t.Fatal("a login that failed was marked ready")
		}
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "Dockerfile.op")); err != nil {
		t.Error("the 1Password recipe lacks its Dockerfile")
	}
}

func TestStoreLoginRejectsAnUnknownVault(t *testing.T) {
	if err := newStack(t, &fakeDocker{}).StoreLogin(context.Background(), "keychain", nil); !errors.Is(err, onboarding.ErrVaultUnknown) {
		t.Fatal(err)
	}
}

func TestVaultReadsTheMarker(t *testing.T) {
	for marker, ok := range map[string]bool{"bitwarden": true, "1password\n": true, "": false, "other": false} {
		f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
			if args[0] == "cp" {
				return tarOf(t, readyFile, []byte(marker)), nil
			}
			return nil, nil
		}}
		if _, err := newStack(t, f).Vault(context.Background()); (err == nil) != ok {
			t.Errorf("marker %q: err = %v", marker, err)
		}
	}
	f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		if args[0] == "cp" {
			return nil, errors.New("no such file")
		}
		return nil, nil
	}}
	if _, err := newStack(t, f).Vault(context.Background()); !errors.Is(err, onboarding.ErrDockerVaultLogin) {
		t.Fatal(err)
	}
}

func TestConnectSendsTheKeyOnStandardInput(t *testing.T) {
	f := &fakeDocker{}
	s := newStack(t, f)
	s.vault = Bitwarden
	if err := s.Connect(context.Background(), []byte("CANARY-KEY")); err != nil {
		t.Fatal(err)
	}
	noSecretIn(t, f, "CANARY")
	noSecretOnDisk(t, s.Dir, "CANARY")
	var got string
	for _, c := range f.calls {
		if contains(c.args, "add") {
			got = string(c.stdin)
		}
	}
	if got != "CANARY-KEY" {
		t.Fatalf("stdin = %q", got)
	}
}

func TestConnectRestartsARunningGateway(t *testing.T) {
	f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		switch {
		case contains(args, "ps"):
			return []byte("abc123\n"), nil
		case args[0] == "inspect":
			return []byte("true\n"), nil
		}
		return nil, nil
	}}
	s := newStack(t, f)
	s.vault = Bitwarden
	if err := s.Connect(context.Background(), []byte("k")); err != nil {
		t.Fatal(err)
	}
	if !f.has("exec", "-T", "keylatch", "/keylatch", "connection", "add", "openrouter", "-f", "api_key=@-") || !f.has("restart", "keylatch") {
		t.Fatalf("calls: %v", f.calls)
	}
}

func tryDocker(token, status string, probeErr error) *fakeDocker {
	return &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		switch {
		case args[0] == "cp" && args[2] == "-":
			var b bytes.Buffer
			w := tar.NewWriter(&b)
			w.WriteHeader(&tar.Header{Name: "agent", Mode: 0o400, Size: int64(len(token))})
			w.Write([]byte(token))
			w.Close()
			return b.Bytes(), nil
		case args[0] == "run":
			return []byte(status), probeErr
		}
		return nil, nil
	}}
}

func tryStack(t *testing.T, f *fakeDocker) *Stack {
	s := newStack(t, f)
	s.vault, s.subnet = Bitwarden, netip.MustParsePrefix("172.30.5.0/24")
	return s
}

func TestTryPutsTheTokenOnStandardInputOnly(t *testing.T) {
	tok := jwt(2_000_000)
	f := tryDocker(tok+"\n", "200", nil)
	if err := tryStack(t, f).Try(context.Background()); err != nil {
		t.Fatal(err)
	}
	noSecretIn(t, f, tok)
	run := f.find("run")
	if !bytes.Contains(run.stdin, []byte("Authorization: Bearer "+tok)) {
		t.Fatalf("stdin = %q", run.stdin)
	}
	if url := run.args[len(run.args)-1]; url != "http://172.30.5.2:7878/sdk/openrouter/api/v1/models" {
		t.Fatalf("url = %s", url)
	}
	if !contains(run.args, "keylatch-test_agents") || !contains(run.args, "--read-only") || !contains(run.args, "--pids-limit") {
		t.Fatalf("args = %v", run.args)
	}
}

func TestTryFailsUnlessTheRequestWorked(t *testing.T) {
	for _, status := range []string{"401", "502", "000", ""} {
		if err := tryStack(t, tryDocker(jwt(2_000_000), status, nil)).Try(context.Background()); !errors.Is(err, onboarding.ErrDockerTryFailed) {
			t.Errorf("status %q: err = %v", status, err)
		}
	}
	f := tryDocker(jwt(2_000_000), "", &ExitError{Err: errors.New("exit 7")})
	if err := tryStack(t, f).Try(context.Background()); !errors.Is(err, onboarding.ErrDockerTryFailed) {
		t.Errorf("err = %v", err)
	}
}

func TestTryRefusesATokenThatCouldBreakOutOfItsConfigLine(t *testing.T) {
	f := tryDocker("a\"b\nurl = http://evil", "200", nil)
	if err := tryStack(t, f).Try(context.Background()); err == nil {
		t.Fatal("a token with a quote was sent")
	}
	if f.find("run") != nil {
		t.Fatal("the probe ran")
	}
}

func TestPassLive(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	for name, tc := range map[string]struct {
		tok string
		ok  bool
	}{
		"hours left":   {jwt(now.Add(time.Hour).Unix()), true},
		"almost out":   {jwt(now.Add(5 * time.Minute).Unix()), false},
		"expired":      {jwt(now.Add(-time.Minute).Unix()), false},
		"not a token":  {"nope", false},
		"no expiry":    {"e30.e30.sig", false},
		"bad payload":  {"a.!!.c", false},
		"empty":        {"", false},
		"two sections": {"a.b", false},
	} {
		t.Run(name, func(t *testing.T) {
			err := newStack(t, tryDocker(tc.tok, "", nil)).PassLive(context.Background())
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v", err)
			}
			if err != nil && !errors.Is(err, onboarding.ErrDockerNoToken) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestCreatePassRunsOnThePersonsTerminal(t *testing.T) {
	f := &fakeDocker{}
	s := newStack(t, f)
	s.vault = Bitwarden
	if err := s.CreatePass(context.Background()); err != nil {
		t.Fatal(err)
	}
	line := strings.Join(f.calls[len(f.calls)-1].args, " ")
	for _, want := range []string{"exec keylatch /keylatch gateway token create", "--allow openrouter.models.list", "--ttl 1h", "--quiet", "--out /tokens/t/agent"} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %q in %s", want, line)
		}
	}
	if strings.Contains(line, " -T ") {
		t.Error("the prompt needs a terminal")
	}
}

func TestRunningNeedsAHealthyContainer(t *testing.T) {
	for health, ok := range map[string]bool{"healthy": true, "starting": false, "unhealthy": false} {
		f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
			if contains(args, "ps") {
				return []byte("abc\n"), nil
			}
			return []byte(health + "\n"), nil
		}}
		s := newStack(t, f)
		s.vault = Bitwarden
		err := s.Running(context.Background())
		if (err == nil) != ok || (err != nil && !errors.Is(err, onboarding.ErrDockerStart)) {
			t.Errorf("%s: err = %v", health, err)
		}
	}
	s := newStack(t, &fakeDocker{})
	s.vault = Bitwarden
	if err := s.Running(context.Background()); !errors.Is(err, onboarding.ErrDockerStart) {
		t.Errorf("no container: err = %v", err)
	}
}

func TestStartMakesTheVolumesAndWaitsForHealth(t *testing.T) {
	f := &fakeDocker{on: dockerNetworks()}
	s := newStack(t, f)
	s.vault = Bitwarden
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]string{{"volume", "create", "keylatch-test-secrets"}, {"volume", "create", "keylatch-test-tokens"}, {"up", "--detach", "--wait"}} {
		if !f.has(want...) {
			t.Errorf("no call %v", want)
		}
	}
}

func TestDownloadPullsOnlyWhatIsMissing(t *testing.T) {
	f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		if args[0] == "image" && !contains(args, "keylatch:test") {
			return nil, errors.New("no such image")
		}
		return nil, nil
	}}
	if err := newStack(t, f).Download(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.has("pull", "--quiet", "keylatch:test") || !f.has("pull", "--quiet", DefaultProbeImage) {
		t.Fatalf("calls: %v", f.calls)
	}
	offline := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) { return nil, errors.New("offline") }}
	if err := newStack(t, offline).Download(context.Background()); !errors.Is(err, onboarding.ErrDockerImage) {
		t.Fatal(err)
	}
}

func TestTheHolderContainerHasItsOwnNameAndIsRemovedAfterUse(t *testing.T) {
	f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		if args[0] == "cp" {
			return nil, errors.New("boom")
		}
		return nil, nil
	}}
	s := newStack(t, f)
	if _, err := s.copyOut(context.Background(), "v", "/m", "f"); err == nil {
		t.Fatal("expected an error")
	}
	create, last := f.find("create"), f.calls[len(f.calls)-1]
	name := create.args[2]
	if !strings.HasPrefix(name, "keylatch-test-holder-") || len(name) <= len("keylatch-test-holder-") {
		t.Fatalf("name = %s", name)
	}
	if !contains(create.args, "dev.keylatch.holder=keylatch-test") || !contains(create.args, "--pids-limit") {
		t.Fatalf("create = %v", create.args)
	}
	if strings.Join(last.args, " ") != "rm --force "+name {
		t.Fatalf("last call: %v", last.args)
	}
	if f.has("rm", "--force", "keylatch-test-holder") {
		t.Fatal("a container the setup did not make was removed")
	}
	s.copyOut(context.Background(), "v", "/m", "f")
	if f.calls[len(f.calls)-1].args[2] == name {
		t.Fatal("two holders share a name")
	}
}

func TestBeginTakesALockAndRemovesOnlyLabelledHolders(t *testing.T) {
	f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		if args[0] == "ps" {
			return []byte("aaa\nbbb\n"), nil
		}
		return nil, nil
	}}
	s := newStack(t, f)
	release, err := s.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !f.has("ps", "--all", "--quiet", "--filter", "label=dev.keylatch.holder=keylatch-test") || !f.has("rm", "--force", "aaa", "bbb") {
		t.Fatalf("calls: %v", f.calls)
	}
	if _, err := s.Begin(context.Background()); !errors.Is(err, onboarding.ErrDockerBusy) {
		t.Fatalf("a second run was let in: %v", err)
	}
	release()
	again, err := s.Begin(context.Background())
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}
	again()
}

func TestTargetRefusesDockerOnAnotherComputer(t *testing.T) {
	for host, want := range map[string]error{
		"tcp://10.0.0.5:2375": onboarding.ErrDockerRemote, "ssh://me@box": onboarding.ErrDockerRemote,
		"http://x": onboarding.ErrDockerRemote, "unix:///run/user/1000/podman/podman.sock": nil,
		"unix:///var/run/docker.sock": nil, "npipe:////./pipe/docker_engine": nil,
	} {
		s := newStack(t, &fakeDocker{})
		s.DockerHost = host
		got, err := s.Target(context.Background())
		if !errors.Is(err, want) && (err != nil || want != nil) {
			t.Errorf("%s: err = %v", host, err)
		}
		if want == nil && (host == "unix:///var/run/docker.sock" || strings.HasPrefix(host, "npipe")) && got != "" {
			t.Errorf("%s: the default host is shown as %q", host, got)
		}
		if host == "unix:///run/user/1000/podman/podman.sock" && got != host {
			t.Errorf("a local socket that is not the default must be shown, got %q", got)
		}
	}
	f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		if args[0] == "context" {
			return []byte("ssh://me@box\n"), nil
		}
		return nil, nil
	}}
	if _, err := newStack(t, f).Target(context.Background()); !errors.Is(err, onboarding.ErrDockerRemote) {
		t.Fatalf("a remote context was let through: %v", err)
	}
	if _, err := newStack(t, &fakeDocker{}).Target(context.Background()); err != nil {
		t.Fatalf("the default context was refused: %v", err)
	}
}

func TestFilterEnvKeepsOnlyWhatDockerNeeds(t *testing.T) {
	got := filterEnv([]string{"PATH=/bin", "DOCKER_HOST=unix:///s", "COMPOSE_FILE=/evil", "COMPOSE_PROJECT_NAME=x", "KEYLATCH_IMAGE=evil",
		"KEYLATCH_SUBNET=1.2.3.0/24", "KEYLATCH_GATEWAY_IP=1.2.3.4", "KEYLATCH_PROJECT=x", "OP_SERVICE_ACCOUNT_TOKEN=t", "HOME=/h"})
	if strings.Join(got, " ") != "PATH=/bin DOCKER_HOST=unix:///s HOME=/h" {
		t.Fatalf("env = %v", got)
	}
}

func TestAnOverrideFileIsRefusedWithItsPath(t *testing.T) {
	for _, name := range overrideNames {
		s := newStack(t, &fakeDocker{})
		if err := s.CheckFolder(); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(s.Dir, name)
		os.WriteFile(p, []byte("services: {}"), 0o600)
		err := s.CheckFolder()
		var n *onboarding.NextStepError
		if !errors.Is(err, onboarding.ErrDockerOverride) || !errors.As(err, &n) || !strings.Contains(n.Message, p) {
			t.Fatalf("%s: err = %v", name, err)
		}
		s.vault = Bitwarden
		if err := s.writeRecipe(context.Background()); !errors.Is(err, onboarding.ErrDockerOverride) {
			t.Fatalf("the recipe was written beside an override: %v", err)
		}
		if strings.Contains(strings.Join(s.composeArgs(), " "), "override") {
			t.Fatal("compose is told to read an override")
		}
	}
}

func TestTheRecipeFolderMustBeAPlainFolder(t *testing.T) {
	s := newStack(t, &fakeDocker{})
	target := t.TempDir()
	os.MkdirAll(filepath.Dir(s.Dir), 0o700)
	if err := os.Symlink(target, s.Dir); err != nil {
		t.Skip(err)
	}
	if err := s.CheckFolder(); !errors.Is(err, onboarding.ErrDockerFolder) {
		t.Fatalf("err = %v", err)
	}
}

func TestTheRecipeReplacesASymlinkAndNeverWritesThroughIt(t *testing.T) {
	s := newStack(t, &fakeDocker{})
	s.vault = Bitwarden
	if err := s.CheckFolder(); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	for _, n := range []string{"compose.yaml", ".env"} {
		if err := os.Symlink(victim, filepath.Join(s.Dir, n)); err != nil {
			t.Skip(err)
		}
	}
	if err := s.writeRecipe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("the file behind the symlink was written: %q", b)
	}
	for _, n := range []string{"compose.yaml", ".env"} {
		fi, err := os.Lstat(filepath.Join(s.Dir, n))
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", n, fi, err)
		}
	}
}

func TestPreviousSubnetIsParsedMaskedAndPrivate(t *testing.T) {
	for in, want := range map[string]string{
		"172.30.5.0/24": "172.30.5.0/24", "172.30.5.9/24": "172.30.5.0/24", " 10.1.2.0/24 ": "10.1.2.0/24",
		"8.8.8.0/24": "", "172.30.0.0/16": "", "garbage": "", "": "", "fd00::/24": "", "172.30.5.0/24 extra": "",
	} {
		s := newStack(t, &fakeDocker{})
		os.MkdirAll(s.Dir, 0o700)
		os.WriteFile(filepath.Join(s.Dir, ".env"), []byte("KEYLATCH_SUBNET="+in+"\n"), 0o600)
		got, ok := s.previousSubnet()
		if (want == "") == ok || (ok && got.String() != want) {
			t.Errorf("%q: got %v %v, want %q", in, got, ok, want)
		}
	}
}

func TestImageRefPinsOnlyWhenTheDigestIsKnown(t *testing.T) {
	if got := ImageRef("v0.1.0", ""); got != "ghcr.io/keylatch/keylatch:0.1.0" {
		t.Fatal(got)
	}
	if got := ImageRef("0.1.0", "sha256:abc"); got != "ghcr.io/keylatch/keylatch:0.1.0@sha256:abc" {
		t.Fatal(got)
	}
	if (&Stack{Image: "x:1"}).Pinned() || !(&Stack{Image: "x:1@sha256:ab"}).Pinned() {
		t.Fatal("Pinned is wrong")
	}
}

func TestConnectedNeedsAnOpenRouterConnection(t *testing.T) {
	for out, ok := range map[string]bool{`[]`: false, `[{"name":"openrouter"}]`: true, `[{"name":"openai"}]`: false} {
		f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) { return []byte(out), nil }}
		s := newStack(t, f)
		s.vault = Bitwarden
		if err := s.Connected(context.Background()); (err == nil) != ok {
			t.Errorf("%s: err = %v", out, err)
		}
	}
}
