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
	"runtime"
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
	// limited is set when the call had a time limit.
	limited bool
}

func (f *fakeDocker) Output(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	var in []byte
	if stdin != nil {
		in, _ = io.ReadAll(stdin)
	}
	_, limited := ctx.Deadline()
	f.calls = append(f.calls, call{args, in, limited})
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
		OS:  "linux",
	}
}

// runtimeOS is the system the tests run on.
const runtimeOS = runtime.GOOS

// useOS makes the commands and rules of the code those of goosName for one test.
func useOS(t *testing.T, goosName string) {
	t.Helper()
	old := goos
	goos = goosName
	t.Cleanup(func() { goos = old })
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

func jwt(exp int64) string { return jwtRenewable(exp, 0) }

func jwtRenewable(exp, renew int64) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(fmt.Sprintf(`{"exp":%d,"renew_until":%d}`, exp, renew))) + ".sig"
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
	f := tryDocker(tok+"\n", "{}\n200", nil)
	if err := tryStack(t, f).Try(context.Background()); err != nil {
		t.Fatal(err)
	}
	noSecretIn(t, f, tok)
	run := f.find("run")
	if !bytes.Contains(run.stdin, []byte("Authorization: Bearer "+tok)) {
		t.Fatalf("stdin = %q", run.stdin)
	}
	if url := run.args[len(run.args)-1]; url != "http://172.30.5.2:7878/sdk/openrouter/api/v1/chat/completions" {
		t.Fatalf("url = %s", url)
	}
	if !contains(run.args, "keylatch-test_agents") || !contains(run.args, "--read-only") || !contains(run.args, "--pids-limit") {
		t.Fatalf("args = %v", run.args)
	}
}

func TestTryFailsUnlessTheRequestWorked(t *testing.T) {
	for _, status := range []string{"{}\n401", "502", "0", "{}\n429", "\n402"} {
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
		"hours left":          {jwt(now.Add(time.Hour).Unix()), true},
		"renewable for weeks": {jwtRenewable(now.Add(time.Minute).Unix(), now.Add(700*time.Hour).Unix()), true},
		"almost out":          {jwt(now.Add(5 * time.Minute).Unix()), false},
		"expired":             {jwt(now.Add(-time.Minute).Unix()), false},
		"not a token":         {"nope", false},
		"no expiry":           {"e30.e30.sig", false},
		"bad payload":         {"a.!!.c", false},
		"empty":               {"", false},
		"two sections":        {"a.b", false},
	} {
		t.Run(name, func(t *testing.T) {
			err := tryStack(t, tryDocker(tc.tok, "{}\n200", nil)).PassLive(context.Background())
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v", err)
			}
			if err != nil && !errors.Is(err, onboarding.ErrDockerNoToken) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestPassLiveAsksTheGatewayAndTrustsItsRefusal(t *testing.T) {
	tok := jwt(time.Unix(1_000_000, 0).Add(time.Hour).Unix())
	for _, code := range []string{"token_expired", "token_revoked", "token_invalid", "missing_token"} {
		f := tryDocker(tok, `{"error":"`+code+`","message":"x"}`+"\n401", nil)
		if err := tryStack(t, f).PassLive(context.Background()); !errors.Is(err, onboarding.ErrDockerNoToken) {
			t.Errorf("%s: err = %v", code, err)
		}
	}
	if err := tryStack(t, tryDocker(tok, `{"error":{"code":401}}`+"\n401", nil)).PassLive(context.Background()); err != nil {
		t.Errorf("an upstream 401 is not the pass: %v", err)
	}
	f := tryDocker(tok, "", &ExitError{Err: errors.New("exit 125")})
	if err := tryStack(t, f).PassLive(context.Background()); !errors.Is(err, onboarding.ErrCannotCheck) {
		t.Errorf("a probe that could not run was taken for a dead pass: %v", err)
	}
}

func TestTryExplainsEachFailureWithAUsefulNextStep(t *testing.T) {
	cases := map[string]struct{ message, next string }{
		"{}\n401":                             {"did not accept the key", "exec --interactive keylatch /keylatch connection add openrouter"},
		`{"error":"token_expired"}` + "\n401": {"turned the pass away", "keylatch setup docker"},
		"\n402":                               {"no credit", "keylatch setup docker"},
		"\n429":                               {"slowing", "keylatch setup docker"},
		"\n503":                               {"did not answer (status 503)", "logs keylatch"},
		"\n404":                               {"status 404", "logs keylatch"},
	}
	for reply, want := range cases {
		err := tryStack(t, tryDocker(jwt(2_000_000), reply, nil)).Try(context.Background())
		var n *onboarding.NextStepError
		if !errors.As(err, &n) || !strings.Contains(n.Message, want.message) || !strings.Contains(n.Next, want.next) {
			t.Errorf("%q: %+v", reply, err)
		}
	}
	if next := func() string {
		var n *onboarding.NextStepError
		errors.As(tryStack(t, tryDocker(jwt(2_000_000), "\n503", nil)).Try(context.Background()), &n)
		return n.Next
	}(); !strings.HasPrefix(next, "docker compose --project-name keylatch-test --project-directory ") {
		t.Errorf("the log command is not a real one: %s", next)
	}
	err := tryStack(t, tryDocker(jwt(2_000_000), "", &ExitError{Err: errors.New("exit 125")})).Try(context.Background())
	var n *onboarding.NextStepError
	if !errors.As(err, &n) || !strings.Contains(n.Message, "could not be sent") {
		t.Errorf("err = %v", err)
	}
}

func TestTheRequestThatProvesTheKeyNeedsTheKey(t *testing.T) {
	f := tryDocker(jwt(2_000_000), "{}\n200", nil)
	if err := tryStack(t, f).Try(context.Background()); err != nil {
		t.Fatal(err)
	}
	run := f.find("run")
	if !contains(run.args, "POST") || !strings.Contains(string(run.stdin), "chat") && !strings.Contains(string(run.stdin), "messages") {
		t.Fatalf("the proof is not a chat request: %v %q", run.args, run.stdin)
	}
	if !bytes.Contains(run.stdin, []byte(`max_tokens\":1`)) {
		t.Fatalf("the proof is not the smallest request: %q", run.stdin)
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
	for _, want := range []string{"exec keylatch /keylatch gateway token create", "--allow openrouter.models.list", "--ttl 1h", "--renewable-for 720h", "--quiet", "--out /tokens/t/agent"} {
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
			if contains(args, "{{.Config.Image}}") {
				return []byte("keylatch:test\n"), nil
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

// hostPath is an absolute path of a socket on this computer: a Windows drive
// path there, since a path that starts with a slash is not absolute on Windows.
func hostPath(p string) string {
	if runtime.GOOS == "windows" {
		return "C:" + filepath.FromSlash(p)
	}
	return p
}

// unixHost is the DOCKER_HOST of a unix socket at p.
func unixHost(p string) string { return "unix://" + hostPath(p) }

func targetStack(t *testing.T, host string) *Stack {
	s := newStack(t, &fakeDocker{})
	s.DockerHost = host
	s.RuntimeDir = hostPath("/run/user/1000")
	s.UID = func() int { return 1000 }
	s.Owner = func(string) (int, error) { return 1000, nil }
	return s
}

func TestTargetRefusesDockerOnAnotherComputer(t *testing.T) {
	for _, host := range []string{"tcp://10.0.0.5:2375", "ssh://me@box", "http://x", "unix://relative.sock", "fd://"} {
		if _, err := targetStack(t, host).Target(context.Background()); !errors.Is(err, onboarding.ErrDockerRemote) {
			t.Errorf("%s: err = %v", host, err)
		}
	}
}

func TestTargetAcceptsTheStandardSocketsSilently(t *testing.T) {
	standard := map[string]string{
		"unix:///var/run/docker.sock": "", "npipe:////./pipe/docker_engine": "",
		"npipe:////./pipe/dockerDesktopLinuxEngine":   "npipe:////./pipe/dockerDesktopLinuxEngine",
		unixHost("/run/user/1000/podman/podman.sock"): unixHost("/run/user/1000/podman/podman.sock"),
		unixHost("/run/user/1000/docker.sock"):        unixHost("/run/user/1000/docker.sock"),
	}
	if runtime.GOOS != "windows" {
		// The system sockets of Linux are not paths on Windows, where Docker listens on a pipe.
		standard[unixHost("/run/podman/podman.sock")] = unixHost("/run/podman/podman.sock")
	}
	for host, shown := range standard {
		got, err := targetStack(t, host).Target(context.Background())
		if err != nil || got != shown {
			t.Errorf("%s: got %q, %v", host, got, err)
		}
	}
	if _, err := targetStack(t, unixHost("/run/user/1001/podman/podman.sock")).Target(context.Background()); !errors.Is(err, onboarding.ErrDockerSocket) {
		t.Errorf("another user's runtime directory was accepted silently: %v", err)
	}
	if runtime.GOOS == "windows" {
		// A path that starts with a slash means nothing to Windows: refused, not guessed at.
		if _, err := targetStack(t, "unix:///run/podman/podman.sock").Target(context.Background()); !errors.Is(err, onboarding.ErrDockerRemote) {
			t.Errorf("a posix socket path on Windows: %v", err)
		}
	}
}

func TestTargetNeedsConfirmationForAnotherSocketOfYourOwn(t *testing.T) {
	s := targetStack(t, unixHost("/home/me/odd.sock"))
	if _, err := s.Target(context.Background()); !errors.Is(err, onboarding.ErrDockerSocket) {
		t.Fatalf("err = %v", err)
	}
	s.ConfirmedHost = unixHost("/home/me/odd.sock")
	if _, err := s.Target(context.Background()); err != nil {
		t.Fatalf("a confirmed socket was refused: %v", err)
	}
	s.Owner = func(string) (int, error) { return 0, nil }
	s.ConfirmedHost = ""
	if _, err := s.Target(context.Background()); !errors.Is(err, onboarding.ErrDockerSocket) {
		t.Fatalf("a root-owned socket needs the person's yes too: %v", err)
	}
}

func TestTargetRefusesASocketOfSomeoneElseEvenWhenConfirmed(t *testing.T) {
	s := targetStack(t, unixHost("/tmp/evil.sock"))
	s.Owner = func(string) (int, error) { return 1001, nil }
	s.ConfirmedHost = unixHost("/tmp/evil.sock")
	if _, err := s.Target(context.Background()); !errors.Is(err, onboarding.ErrDockerSocketOwner) {
		t.Fatalf("err = %v", err)
	}
	s.Owner = func(string) (int, error) { return 0, errors.New("no such file") }
	if _, err := s.Target(context.Background()); !errors.Is(err, onboarding.ErrDockerSocketOwner) {
		t.Fatalf("a socket that cannot be checked was accepted: %v", err)
	}
}

func TestTargetFailsClosedWhenTheContextCannotBeRead(t *testing.T) {
	for name, on := range map[string]func([]string, []byte) ([]byte, error){
		"error": func([]string, []byte) ([]byte, error) { return nil, errors.New("boom") },
		"empty": func([]string, []byte) ([]byte, error) { return []byte("\n"), nil },
	} {
		s := newStack(t, &fakeDocker{on: on})
		if _, err := s.Target(context.Background()); !errors.Is(err, onboarding.ErrDockerStopped) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	f := &fakeDocker{on: func([]string, []byte) ([]byte, error) { return []byte("ssh://me@box\n"), nil }}
	if _, err := newStack(t, f).Target(context.Background()); !errors.Is(err, onboarding.ErrDockerRemote) {
		t.Errorf("a remote context was let through: %v", err)
	}
	f = &fakeDocker{on: func([]string, []byte) ([]byte, error) { return []byte("unix:///var/run/docker.sock\n"), nil }}
	if got, err := newStack(t, f).Target(context.Background()); err != nil || got != "" {
		t.Errorf("the default context: %q, %v", got, err)
	}
}

// dockerName is the file name of the docker program on this system.
func dockerName() string {
	if runtime.GOOS == "windows" {
		return "docker.exe"
	}
	return "docker"
}

func fakeDockerOnPath(t *testing.T, mode os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, dockerName()), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return dir
}

func TestNewExecResolvesOneAbsolutePath(t *testing.T) {
	useOS(t, runtimeOS) // these look at this computer's real folders
	dir := fakeDockerOnPath(t, 0o755)
	e, err := NewExec()
	if err != nil || e.Path() != filepath.Join(dir, dockerName()) {
		t.Fatalf("exec = %v, %v", e, err)
	}
}

func TestNewExecRefusesAWorldWritableDirectoryAndARelativePath(t *testing.T) {
	useOS(t, runtimeOS)            // these look at this computer's real folders
	if runtime.GOOS != "windows" { // Windows has no permission bits to read
		fakeDockerOnPath(t, 0o777)
		if _, err := NewExec(); !errors.Is(err, onboarding.ErrDockerBinary) {
			t.Fatalf("a world-writable directory: %v", err)
		}
	}
	dir := fakeDockerOnPath(t, 0o755)
	t.Chdir(dir)
	t.Setenv("PATH", ".")
	if _, err := NewExec(); !errors.Is(err, onboarding.ErrDockerBinary) {
		t.Fatalf("a relative path: %v", err)
	}
	t.Chdir(t.TempDir()) // Windows looks in the current folder before PATH
	t.Setenv("PATH", t.TempDir())
	if _, err := NewExec(); !errors.Is(err, onboarding.ErrDockerMissing) {
		t.Fatalf("no docker: %v", err)
	}
}

func TestFilterEnvKeepsOnlyWhatDockerNeeds(t *testing.T) {
	got := filterEnv([]string{"PATH=/bin", "DOCKER_HOST=unix:///s", "COMPOSE_FILE=/evil", "COMPOSE_PROJECT_NAME=x", "KEYLATCH_IMAGE=evil",
		"KEYLATCH_SUBNET=1.2.3.0/24", "KEYLATCH_GATEWAY_IP=1.2.3.4", "KEYLATCH_PROJECT=x", "OP_SERVICE_ACCOUNT_TOKEN=t", "HOME=/h"})
	if strings.Join(got, " ") != "PATH=/bin DOCKER_HOST=unix:///s HOME=/h" {
		t.Fatalf("env = %v", got)
	}
	got = filterEnv([]string{"DOCKER_CONFIG=/c", "DOCKER_CERT_PATH=/x", "DOCKER_TLS_VERIFY=1"})
	if len(got) != 0 {
		t.Fatalf("DOCKER_CONFIG and the TLS settings went along without a context: %v", got)
	}
	got = filterEnv([]string{"DOCKER_CONFIG=/c", "DOCKER_CONTEXT=work"})
	if strings.Join(got, " ") != "DOCKER_CONFIG=/c DOCKER_CONTEXT=work" {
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
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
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

func TestRunningReplacesAContainerMadeFromAnOlderImage(t *testing.T) {
	f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		switch {
		case contains(args, "ps"):
			return []byte("abc\n"), nil
		case contains(args, "{{.Config.Image}}"):
			return []byte("ghcr.io/keylatch/keylatch:0.1.0\n"), nil
		}
		return []byte("healthy\n"), nil
	}}
	s := newStack(t, f)
	s.vault = Bitwarden
	if err := s.Running(context.Background()); !errors.Is(err, onboarding.ErrDockerStart) {
		t.Fatalf("an old container was taken for the running one: %v", err)
	}
}

func TestStartBuildsThe1PasswordImageAgain(t *testing.T) {
	f := &fakeDocker{on: dockerNetworks()}
	s := newStack(t, f)
	s.vault = OnePass
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.has("up", "--detach", "--wait", "--build") {
		t.Fatalf("calls: %v", f.calls)
	}
}

func TestAStartFailureNamesTheRealLogCommand(t *testing.T) {
	f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		if contains(args, "up") {
			return nil, errors.New("boom")
		}
		return dockerNetworks()(args, nil)
	}}
	s := newStack(t, f)
	s.vault = Bitwarden
	var n *onboarding.NextStepError
	if err := s.Start(context.Background()); !errors.As(err, &n) || !strings.Contains(n.Next, "--project-name keylatch-test") || !strings.HasSuffix(n.Next, "logs keylatch") {
		t.Fatalf("err = %v", err)
	}
}

// cpFails makes the copy fail with msg; the holder container stays inspectable
// unless gone is set.
func cpFails(msg string, gone bool) *fakeDocker {
	return &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		switch {
		case args[0] == "cp":
			return nil, &ExitError{Stderr: msg, Err: errors.New("exit 1")}
		case args[0] == "inspect" && gone:
			return nil, errors.New("no such container")
		}
		return nil, nil
	}}
}

func TestVaultSeparatesNotStoredFromCouldNotCheck(t *testing.T) {
	// The copy fails and the holder is still there: the file is absent, whatever Docker says.
	for _, msg := range []string{"Could not find the file /secrets/ready in container x", "something unheard of", ""} {
		if _, err := newStack(t, cpFails(msg, false)).Vault(context.Background()); !errors.Is(err, onboarding.ErrDockerVaultLogin) {
			t.Errorf("%q: err = %v", msg, err)
		}
	}
	// The copy fails and the holder cannot be inspected: Docker failed, even when it says "no such file".
	for _, msg := range []string{"no such file or directory", "Cannot connect to the Docker daemon", ""} {
		if _, err := newStack(t, cpFails(msg, true)).Vault(context.Background()); !errors.Is(err, onboarding.ErrCannotCheck) {
			t.Errorf("%q: err = %v", msg, err)
		}
	}
}

func TestAFirstRunIsNotStuckOnCannotCheck(t *testing.T) {
	if err := tryStack(t, cpFails("", false)).PassLive(context.Background()); !errors.Is(err, onboarding.ErrDockerNoToken) || errors.Is(err, onboarding.ErrCannotCheck) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(onboarding.ErrCannotCheck.Message, "docker info") {
		t.Fatalf("cannot_check does not say how to find out what is wrong: %q", onboarding.ErrCannotCheck.Message)
	}
}

func TestOnlyTheFileAskedForIsEverRead(t *testing.T) {
	f := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		if args[0] == "cp" && args[2] == "-" {
			return tarOf(t, "ready", []byte("bitwarden")), nil
		}
		return nil, nil
	}}
	s := newStack(t, f)
	if _, err := s.Vault(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if c.args[0] == "cp" && c.args[1] != "-" && c.args[2] == "-" && !strings.HasSuffix(c.args[1], ":/secrets/ready") {
			t.Fatalf("a copy asked for more than the marker: %v", c.args)
		}
		if c.args[0] == "cp" && strings.HasSuffix(c.args[1], "/.") {
			t.Fatalf("a whole directory was copied: %v", c.args)
		}
	}
	// A reply with another name is not taken for the file.
	g := &fakeDocker{on: func(args []string, _ []byte) ([]byte, error) {
		if args[0] == "cp" {
			return tarOf(t, "bw_password", []byte("bitwarden")), nil
		}
		return nil, nil
	}}
	if _, err := newStack(t, g).Vault(context.Background()); err == nil {
		t.Fatal("a file with another name was read as the marker")
	}
	h := tryDocker(jwt(2_000_000), "{}\n200", nil)
	tryStack(t, h).Try(context.Background())
	for _, c := range h.calls {
		if c.args[0] == "cp" && c.args[2] == "-" && !strings.HasSuffix(c.args[1], ":/tokens/t/agent") {
			t.Fatalf("a copy asked for more than the pass: %v", c.args)
		}
	}
}

func TestConnectedSeparatesNoConnectionFromCouldNotCheck(t *testing.T) {
	s := newStack(t, &fakeDocker{on: func([]string, []byte) ([]byte, error) { return nil, errors.New("exec failed") }})
	s.vault = Bitwarden
	if err := s.Connected(context.Background()); !errors.Is(err, onboarding.ErrCannotCheck) {
		t.Fatalf("err = %v", err)
	}
	s = newStack(t, &fakeDocker{on: func([]string, []byte) ([]byte, error) { return []byte("[]"), nil }})
	s.vault = Bitwarden
	if err := s.Connected(context.Background()); !errors.Is(err, onboarding.ErrKeyRequired) {
		t.Fatalf("err = %v", err)
	}
}

func TestRemoveCommandsNeedNoShellOperator(t *testing.T) {
	cmds := newStack(t, &fakeDocker{}).RemoveCommands()
	if len(cmds) != 2 || !strings.Contains(cmds[0], "--project-name keylatch-test") || !strings.HasSuffix(cmds[0], "down --volumes") ||
		cmds[1] != "docker volume rm keylatch-test-secrets keylatch-test-tokens" {
		t.Fatalf("commands = %q", cmds)
	}
	for _, c := range cmds {
		if strings.Contains(c, "&&") || strings.Contains(c, ";") {
			t.Errorf("a shell operator in %s", c)
		}
	}
}

func TestPrintedCommandsAreQuotedForThePersonsShell(t *testing.T) {
	defer func(g string) { goos = g }(goos)
	s := newStack(t, &fakeDocker{})
	s.Dir = "/home/me/My Stuff/it's/docker"
	goos = "linux"
	if c := s.composeCommand("logs keylatch"); !strings.Contains(c, `--project-directory '/home/me/My Stuff/it'\''s/docker'`) || !strings.Contains(c, `--file '/home/me/My Stuff/it'\''s/docker/compose.yaml'`) {
		t.Errorf("posix: %s", c)
	}
	s.Dir = `C:\Users\Me Too\it's\docker`
	goos = "windows"
	if c := s.composeCommand("logs keylatch"); !strings.Contains(c, `--project-directory 'C:\Users\Me Too\it''s\docker'`) || strings.Contains(c, "&&") {
		t.Errorf("windows: %s", c)
	}
	if quoteArg("plain-name_1.2:3") != "plain-name_1.2:3" || quoteArg("") != "''" {
		t.Error("plain words are quoted, or empty is not")
	}
}

func TestDesktopSocketsAreStandardButStillMustBeYours(t *testing.T) {
	for _, host := range []string{
		unixHost("/Users/me/.docker/run/docker.sock"), unixHost("/Users/me/.colima/default/docker.sock"), unixHost("/Users/me/.colima/work/docker.sock"),
		unixHost("/Users/me/.orbstack/run/docker.sock"), unixHost("/Users/me/.rd/docker.sock"),
		"npipe:////./pipe/dockerDesktopLinuxEngine", "npipe:////./pipe/docker_engine",
	} {
		s := targetStack(t, host)
		s.HomeDir = hostPath("/Users/me")
		if _, err := s.Target(context.Background()); err != nil {
			t.Errorf("%s asked a question: %v", host, err)
		}
	}
	s := targetStack(t, unixHost("/Users/me/.docker/run/docker.sock"))
	s.HomeDir = hostPath("/Users/me")
	s.Owner = func(string) (int, error) { return 501, nil }
	if _, err := s.Target(context.Background()); !errors.Is(err, onboarding.ErrDockerSocketOwner) {
		t.Errorf("a standard socket of someone else was accepted: %v", err)
	}
	s = targetStack(t, unixHost("/Users/other/.docker/run/docker.sock"))
	s.HomeDir = hostPath("/Users/me")
	if _, err := s.Target(context.Background()); !errors.Is(err, onboarding.ErrDockerSocket) {
		t.Errorf("another user's home was standard: %v", err)
	}
}

func TestAConfirmedSocketIsRememberedUntilItChanges(t *testing.T) {
	s := targetStack(t, unixHost("/home/me/odd.sock"))
	if _, err := s.Target(context.Background()); !errors.Is(err, onboarding.ErrDockerSocket) {
		t.Fatal(err)
	}
	if err := s.Confirm(unixHost("/home/me/odd.sock")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(s.Dir, confirmedFile))
	if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("the answer is stored loosely: %v %v", fi, err)
	}
	again := targetStack(t, unixHost("/home/me/odd.sock"))
	again.Dir = s.Dir
	if _, err := again.Target(context.Background()); err != nil {
		t.Fatalf("a remembered answer asked again: %v", err)
	}
	other := targetStack(t, unixHost("/home/me/other.sock"))
	other.Dir = s.Dir
	if _, err := other.Target(context.Background()); !errors.Is(err, onboarding.ErrDockerSocket) {
		t.Fatalf("a changed socket did not ask again: %v", err)
	}
	someone := targetStack(t, unixHost("/home/me/odd.sock"))
	someone.Dir = s.Dir
	someone.Owner = func(string) (int, error) { return 1001, nil }
	if _, err := someone.Target(context.Background()); !errors.Is(err, onboarding.ErrDockerSocketOwner) {
		t.Fatalf("a remembered answer overrode the owner check: %v", err)
	}
}

func TestOnWindowsTheFolderOfDockerIsNotRefusedForItsPermissionBits(t *testing.T) {
	defer func(g string) { goos = g }(goos)
	fakeDockerOnPath(t, 0o777) // what Windows reports for every folder
	goos = "linux"
	if _, err := NewExec(); !errors.Is(err, onboarding.ErrDockerBinary) {
		t.Fatalf("a world-writable folder is refused where bits mean something: %v", err)
	}
	goos = "windows"
	if _, err := NewExec(); err != nil {
		t.Fatalf("every Windows folder looks world-writable, so docker could never run: %v", err)
	}
}

func TestPrintedPathsUseTheSeparatorOfTheSystem(t *testing.T) {
	defer func(g string) { goos = g }(goos)
	s := newStack(t, &fakeDocker{})
	s.Dir = `C:\Users\Me\keylatch\docker`
	goos = "windows"
	if c := s.composeCommand("ps"); !strings.Contains(c, `--file 'C:\Users\Me\keylatch\docker\compose.yaml'`) {
		t.Errorf("windows: %s", c)
	}
	s.Dir = "/home/me/docker"
	goos = "linux"
	if c := s.composeCommand("ps"); !strings.Contains(c, "--file /home/me/docker/compose.yaml") {
		t.Errorf("linux: %s", c)
	}
}

// pathed is a docker that says where its program is.
type pathed struct {
	*fakeDocker
	p string
}

func (p pathed) Path() string { return p.p }

func TestOnWindowsADockerOutsideProgramFilesNeedsTheYesOfThePerson(t *testing.T) {
	st := func(prog string) *Stack {
		s := newStack(t, &fakeDocker{})
		s.OS = "windows"
		s.Docker = pathed{&fakeDocker{}, prog}
		s.ProgramFiles = []string{`C:\Program Files`, `C:\Program Files (x86)`}
		return s
	}
	for _, ok := range []string{`C:\Program Files\Docker\Docker\resources\bin\docker.exe`, `c:\program files (x86)\Docker\docker.exe`} {
		if err := st(ok).Program(); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{`C:\Users\Me\bin\docker.exe`, `C:\Program Files Evil\docker.exe`, `D:\Program Files\docker.exe`} {
		if err := st(bad).Program(); !errors.Is(err, onboarding.ErrDockerProgram) || !strings.Contains(err.Error(), bad) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	s := st(`C:\Users\Me\bin\docker.exe`)
	if err := s.ConfirmProgram(); err != nil {
		t.Fatal(err)
	}
	if err := s.Program(); err != nil {
		t.Fatalf("a confirmed program asked again: %v", err)
	}
	again := st(`c:\users\me\BIN\docker.exe`)
	again.Dir = s.Dir
	if err := again.Program(); err != nil {
		t.Fatalf("a remembered answer asked again: %v", err)
	}
	moved := st(`C:\Users\Me\other\docker.exe`)
	moved.Dir = s.Dir
	if err := moved.Program(); !errors.Is(err, onboarding.ErrDockerProgram) {
		t.Fatalf("a changed path was accepted: %v", err)
	}
	elsewhere := st(`/home/me/bin/docker`)
	elsewhere.OS = "linux"
	if err := elsewhere.Program(); err != nil {
		t.Fatalf("elsewhere there is no question: %v", err)
	}
}

func TestTheSystemOfTheStackDecidesWhetherTheProgramIsAsked(t *testing.T) {
	s := newStack(t, &fakeDocker{})
	s.Docker = pathed{&fakeDocker{}, `C:\Users\Me\docker.exe`}
	s.OS = "windows"
	if err := s.Program(); !errors.Is(err, onboarding.ErrDockerProgram) {
		t.Fatalf("err = %v", err)
	}
	s.OS = "linux"
	if err := s.Program(); err != nil {
		t.Fatal(err)
	}
}
