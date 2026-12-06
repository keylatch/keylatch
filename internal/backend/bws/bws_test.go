package bws

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
)

const (
	project = "11111111-2222-3333-4444-555555555555"
	other   = "99999999-2222-3333-4444-555555555555"
	sec1    = "aaaaaaaa-0000-0000-0000-000000000001"
	sec2    = "aaaaaaaa-0000-0000-0000-000000000002"
)

// token is built at run time so the file carries no credential-shaped literal.
var token = strings.Join([]string{"0", "machine", "token"}, ".")

type call struct {
	env  []string
	name string
	args []string
}

type fakeRunner struct {
	calls []call
	reply func(args []string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, call{env: env, name: name, args: args})
	return f.reply(args)
}

const list = `[
 {"id":"` + sec1 + `","projectId":"` + project + `","key":"stripe/api_key","value":"sk-one"},
 {"id":"` + sec2 + `","projectId":"` + project + `","key":"db/password","value":"pw-two"}
]`

func open(t *testing.T, reply func([]string) ([]byte, error)) (*Backend, *fakeRunner) {
	t.Helper()
	r := &fakeRunner{reply: reply}
	b, err := Open(Options{AccessToken: token, ProjectID: project, Runner: r, Env: func(k string) string {
		switch k {
		case "PATH":
			return "/usr/bin"
		case "SystemRoot":
			// The one other name forwarded, and only on Windows, where the CLI
			// cannot start without it.
			return `C:\Windows`
		}
		return "must-not-leak"
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b, r
}

func listing(args []string) ([]byte, error) {
	if len(args) >= 2 && args[0] == "secret" && args[1] == "list" {
		return []byte(list), nil
	}
	return nil, errors.New("unexpected " + strings.Join(args, " "))
}

func TestOpenValidation(t *testing.T) {
	for name, o := range map[string]Options{
		"no token":    {ProjectID: project},
		"bad project": {AccessToken: token, ProjectID: "not-a-uuid"},
		"http server": {AccessToken: token, ProjectID: project, ServerURL: "http://vault.example"},
	} {
		if _, err := Open(o); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	b, err := Open(Options{AccessToken: token, ProjectID: project})
	if err != nil || b.Name() != "bws" || b.ID() != "bws:"+project || b.opts.Bin != "bws" {
		t.Fatalf("defaults = %+v, %v", b, err)
	}
	if !slices.Contains(b.Capabilities(), backend.CapNetworkedFetch) {
		t.Fatal("bws reaches the network")
	}
}

func TestGetByKey(t *testing.T) {
	b, r := open(t, listing)
	v, m, err := b.Get(context.Background(), "db/password")
	if err != nil || string(v) != "pw-two" || m.Backend != "bws" || m.Path != "db/password" {
		t.Fatalf("Get = %q, %+v, %v", v, m, err)
	}
	if _, _, err := b.Get(context.Background(), "missing"); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	if len(r.calls) != 2 || r.calls[0].name != "bws" {
		t.Fatalf("calls = %+v", r.calls)
	}
}

func TestGetAmbiguousKeyIsRefused(t *testing.T) {
	b, _ := open(t, func([]string) ([]byte, error) {
		return []byte(`[{"id":"` + sec1 + `","key":"dup","value":"a"},{"id":"` + sec2 + `","key":"dup","value":"b"}]`), nil
	})
	if _, _, err := b.Get(context.Background(), "dup"); err == nil || !strings.Contains(err.Error(), "UUID") {
		t.Fatalf("ambiguous key = %v", err)
	}
}

func TestGetByUUIDStaysInsideTheProject(t *testing.T) {
	b, r := open(t, func(args []string) ([]byte, error) {
		switch args[2] {
		case sec1:
			return []byte(`{"id":"` + sec1 + `","projectId":"` + project + `","key":"k","value":"v1"}`), nil
		case sec2:
			return []byte(`{"id":"` + sec2 + `","projectId":"` + other + `","key":"k","value":"v2"}`), nil
		}
		return nil, &cliError{code: 1, msg: "[404 Not Found] Resource not found."}
	})
	if v, _, err := b.Get(context.Background(), sec1); err != nil || string(v) != "v1" {
		t.Fatalf("in project = %q, %v", v, err)
	}
	if _, _, err := b.Get(context.Background(), sec2); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("other project = %v", err)
	}
	if _, _, err := b.Get(context.Background(), "bbbbbbbb-0000-0000-0000-000000000009"); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("unknown secret = %v", err)
	}
	if got := r.calls[0].args; got[0] != "secret" || got[1] != "get" || got[2] != sec1 {
		t.Fatalf("args = %v", got)
	}
}

func TestMalformedReplies(t *testing.T) {
	b, _ := open(t, func([]string) ([]byte, error) { return []byte("not json"), nil })
	if _, _, err := b.Get(context.Background(), "k"); err == nil {
		t.Fatal("a malformed list was accepted")
	}
	if _, err := b.List(context.Background(), ""); err == nil {
		t.Fatal("a malformed list was accepted")
	}
	if _, _, err := b.Get(context.Background(), sec1); errors.Is(err, backend.ErrNotFound) || err == nil {
		t.Fatalf("a malformed secret = %v", err)
	}
	failing, _ := open(t, func([]string) ([]byte, error) { return nil, errors.New("exit 1") })
	if _, err := failing.List(context.Background(), ""); err == nil {
		t.Fatal("a CLI failure was ignored")
	}
}

func TestList(t *testing.T) {
	b, _ := open(t, listing)
	got, err := b.List(context.Background(), "db/")
	if err != nil || len(got) != 1 || got[0].Path != "db/password" || !got[0].Exists {
		t.Fatalf("List = %+v, %v", got, err)
	}
	all, _ := b.List(context.Background(), "")
	if len(all) != 2 {
		t.Fatalf("List all = %d", len(all))
	}
}

func TestWritesAreRefused(t *testing.T) {
	b, r := open(t, listing)
	ctx := context.Background()
	for _, err := range []error{
		b.Set(ctx, "k", []byte("v"), backend.Meta{}),
		b.Delete(ctx, "k"),
		b.SetMeta(ctx, "k", vmeta.Meta{}),
		b.SetVersioned(ctx, "k", 1, nil),
		b.DeleteVersioned(ctx, "k", 1),
	} {
		if !errors.Is(err, backend.ErrNotSupported) {
			t.Errorf("a write returned %v", err)
		}
	}
	if _, err := b.GetMeta(ctx, "k"); !errors.Is(err, backend.ErrNotSupported) {
		t.Error("GetMeta is supported")
	}
	if _, err := b.ListMeta(ctx, ""); !errors.Is(err, backend.ErrNotSupported) {
		t.Error("ListMeta is supported")
	}
	if _, err := b.GetVersioned(ctx, "k", 1); !errors.Is(err, backend.ErrNotSupported) {
		t.Error("GetVersioned is supported")
	}
	if len(r.calls) != 0 {
		t.Fatalf("a refused write ran the CLI: %+v", r.calls)
	}
}

func TestTheTokenStaysOutOfArgvAndTheCallerEnvironment(t *testing.T) {
	b, r := open(t, listing)
	if _, err := b.List(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	c := r.calls[0]
	for _, a := range c.args {
		if strings.Contains(a, token) {
			t.Fatalf("the token is in argv: %v", c.args)
		}
	}
	if !slices.Contains(c.env, "BWS_ACCESS_TOKEN="+token) {
		t.Fatalf("env = %v", c.env)
	}
	allowed := []string{"BWS_ACCESS_TOKEN", "HOME", "XDG_CONFIG_HOME", "USERPROFILE", "APPDATA", "PATH", "SystemRoot"}
	for _, e := range c.env {
		name, _, _ := strings.Cut(e, "=")
		if strings.Contains(e, "must-not-leak") || !slices.Contains(allowed, name) {
			t.Fatalf("the caller's environment leaked: %s", e)
		}
		if name == "SystemRoot" && runtime.GOOS != "windows" {
			t.Fatalf("SystemRoot is forwarded only on Windows: %s", e)
		}
	}
	var home string
	for _, e := range c.env {
		if h, ok := strings.CutPrefix(e, "HOME="); ok {
			home = h
		}
	}
	if home == "" || home == os.Getenv("HOME") {
		t.Fatalf("the CLI runs in the user's home: %q", home)
	}
	if info, err := os.Stat(home); err != nil || !info.IsDir() {
		t.Fatalf("private home: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("the private home outlived the backend: %v", err)
	}
	if _, err := b.List(context.Background(), ""); err == nil {
		t.Fatal("a closed backend ran the CLI")
	}
	if err := b.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}
}

func TestServerURLIsPassedAsAFlag(t *testing.T) {
	r := &fakeRunner{reply: listing}
	b, err := Open(Options{AccessToken: token, ProjectID: project, ServerURL: "https://bw.example.org", Bin: "/opt/bws", Runner: r})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close() //nolint:errcheck
	if _, err := b.List(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	args := strings.Join(r.calls[0].args, " ")
	if r.calls[0].name != "/opt/bws" || !strings.Contains(args, "--server-url https://bw.example.org") || !strings.Contains(args, "--output json") {
		t.Fatalf("call = %+v", r.calls[0])
	}
}

func TestExecRunnerIsolatesTheEnvironment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake CLI is a shell script")
	}
	dir := t.TempDir()
	dump := filepath.Join(dir, "env.txt")
	bin := filepath.Join(dir, "bws")
	script := "#!/bin/sh\nenv > '" + dump + "'\nif [ \"$1\" = fail ]; then echo 'boom' >&2; exit 3; fi\necho '[]'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { //nolint:gosec // G306: a test script
		t.Fatal(err)
	}
	t.Setenv("KEYLATCH_TEST_LEAK", "leaked")
	b, err := Open(Options{AccessToken: token, ProjectID: project, Bin: bin, Env: func(k string) string {
		if k == "PATH" {
			return "/usr/bin:/bin"
		}
		return ""
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close() //nolint:errcheck
	if _, err := b.List(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(dump)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "KEYLATCH_TEST_LEAK") || !strings.Contains(string(raw), "BWS_ACCESS_TOKEN="+token) {
		t.Fatalf("child environment:\n%s", raw)
	}
	_, err = ExecRunner{}.Run(context.Background(), []string{"PATH=/usr/bin:/bin"}, bin, "fail")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("a failing CLI = %v", err)
	}
}

func TestFactory(t *testing.T) {
	f, ok := backend.Default.Get("bws")
	if !ok {
		t.Fatal("bws is not registered")
	}
	b, err := f(context.Background(), backend.BackendConfig{Name: "bws", Settings: map[string]interface{}{
		"access_token": token, "project_id": project, "server_url": "https://bw.example.org", "env": func(string) string { return "" },
	}})
	if err != nil || b.Name() != "bws" {
		t.Fatalf("factory = %v, %v", b, err)
	}
	_ = b.Close()
	for name, s := range map[string]map[string]interface{}{
		"unknown key": {"access_token": token, "project_id": project, "surprise": "x"},
		"no token":    {"project_id": project},
	} {
		if _, err := f(context.Background(), backend.BackendConfig{Name: "bws", Settings: s}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// Only the CLI's not-found answer maps to ErrNotFound; an authentication,
// network or timeout failure must not read as a missing secret.
func TestGetByUUIDFailureClassification(t *testing.T) {
	const id = "bbbbbbbb-0000-0000-0000-000000000042"
	for _, tc := range []struct {
		err      error
		notFound bool
	}{
		{&cliError{code: 1, msg: `Error: Received error message from server: [404 Not Found] {"message":"Resource not found."}`}, true},
		{&cliError{code: 1, msg: `Error: Received error message from server: [401 Unauthorized]`}, false},
		{&cliError{code: 1, msg: `Error: error sending request: connection refused`}, false},
		{&cliError{code: 1, msg: `Error: error sending request for url (https://vault.example.org:4040/api): timed out`}, false},
		{&cliError{code: 1, msg: `Error: Received error message from server: [403 Forbidden] {"message":"Resource not found."}`}, false},
		{&cliError{code: 1, msg: `Error: Received error message from server: [500 Internal Server Error] request 404fa1`}, false},
		{context.DeadlineExceeded, false},
		{errors.New("bws not found in PATH"), false},
	} {
		b := &Backend{opts: Options{AccessToken: "t", ProjectID: "aaaaaaaa-0000-0000-0000-000000000001"}, run: errRunner{tc.err}}
		_, _, err := b.Get(context.Background(), id)
		if got := errors.Is(err, backend.ErrNotFound); got != tc.notFound {
			t.Errorf("%v: ErrNotFound = %v, want %v", tc.err, got, tc.notFound)
		}
	}
}

// fakeCLI writes a bws stand-in that runs body, and opens a Backend on it.
func fakeCLI(t *testing.T, body string) *Backend {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake CLI is a shell script")
	}
	bin := filepath.Join(t.TempDir(), "bws")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil { //nolint:gosec // G306: a test script
		t.Fatal(err)
	}
	b, err := Open(Options{AccessToken: token, ProjectID: project, Bin: bin, Env: func(k string) string {
		if k == "PATH" {
			return "/usr/bin:/bin"
		}
		return ""
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

// What the CLI prints and how it exits decides the error: only the server's
// 404 reads as a missing secret.
func TestCLIFailuresByExitAndOutput(t *testing.T) {
	const id = "bbbbbbbb-0000-0000-0000-000000000042"
	for _, tc := range []struct {
		name     string
		body     string
		notFound bool
		wantText string
	}{
		{"not found", `echo 'Error: Received error message from server: [404 Not Found] {"message":"Resource not found."}' >&2; exit 1`, true, ""},
		{"unauthorized", `echo 'Error: Received error message from server: [401 Unauthorized]' >&2; exit 1`, false, "401"},
		{"forbidden", `echo 'Error: Received error message from server: [403 Forbidden]' >&2; exit 1`, false, "403"},
		{"network", `echo 'Error: error sending request: connection refused' >&2; exit 1`, false, "connection refused"},
		{"crash", `exit 101`, false, "exit status 101"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fakeCLI(t, tc.body)
			_, _, err := b.Get(context.Background(), id)
			if err == nil {
				t.Fatal("a failing CLI returned no error")
			}
			if got := errors.Is(err, backend.ErrNotFound); got != tc.notFound {
				t.Errorf("ErrNotFound = %v, want %v: %v", got, tc.notFound, err)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error %q lacks %q", err, tc.wantText)
			}
		})
	}
}

// A CLI that echoes the token on stderr, even right at the length cut, never
// puts it into an error.
func TestStderrTokenIsRedactedBeforeTheCut(t *testing.T) {
	const id = "bbbbbbbb-0000-0000-0000-000000000042"
	pad := strings.Repeat("x", maxStderr-len(token)/2)
	for name, body := range map[string]string{
		"echoed":        `echo "bad token $BWS_ACCESS_TOKEN" >&2; exit 1`,
		"at the cut":    `printf '%s%s' '` + pad + `' "$BWS_ACCESS_TOKEN" >&2; exit 1`,
		"long and tail": `printf '%s' "$BWS_ACCESS_TOKEN" >&2; head -c 4000 /dev/zero | tr '\0' y >&2; exit 1`,
	} {
		t.Run(name, func(t *testing.T) {
			b := fakeCLI(t, body)
			_, _, err := b.Get(context.Background(), id)
			if err == nil {
				t.Fatal("a failing CLI returned no error")
			}
			if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), token[:len(token)/2]) {
				t.Fatalf("the token reached the error: %q", err)
			}
			if len(err.Error()) > maxStderr+256 {
				t.Fatalf("the error is %d bytes", len(err.Error()))
			}
		})
	}
}

func TestBoundedStderr(t *testing.T) {
	if got := boundedStderr([]byte(strings.Repeat("x", 4096))); len(got) > maxStderr+4 {
		t.Errorf("stderr not bounded: %d bytes", len(got))
	}
}

type errRunner struct{ err error }

func (r errRunner) Run(context.Context, []string, string, ...string) ([]byte, error) {
	return nil, r.err
}
