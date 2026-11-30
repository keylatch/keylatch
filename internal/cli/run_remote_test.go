package cli

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway"
)

// remoteRun starts a machine listener whose backend is backend and runs
// `run <connection> --action list-models --remote ...` against it.
func remoteRun(t *testing.T, f *machineFixture, backend *fakeMachineBackend, domain string, extra ...string) (string, error) {
	t.Helper()
	addr, key := f.startListener(t, backend, domain)
	args := append([]string{"run", "mach-demo", "--action", "list-models", "--remote", addr, "--machine-key", key}, extra...)
	err := f.run(t, args...)
	return f.out.String(), err
}

func TestRunRemote_PrintsRedactedBodyAndSendsTheCall(t *testing.T) {
	f := newMachineFixture(t)
	secret := "sk-ant-" + strings.Repeat("a", 30)
	b := &fakeMachineBackend{reply: gateway.MachineCallResult{Status: 200, DurationMs: 7, Body: []byte(`{"models":["a"],"echo":"` + secret + `"}`)}}
	out, err := remoteRun(t, f, b, "apps", "--param", "limit=5", "--param", "q=a=b")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, secret) || !strings.Contains(out, "[REDACTED:") || !strings.Contains(out, `"models"`) {
		t.Fatalf("output = %q", out)
	}
	if len(b.calls) != 1 {
		t.Fatalf("backend saw %d calls", len(b.calls))
	}
	c := b.calls[0]
	if c.Connection != "mach-demo" || c.Action != "list-models" || c.Params["limit"] != "5" || c.Params["q"] != "a=b" || c.Namespace != "" {
		t.Fatalf("call = %+v", c)
	}
}

func TestRunRemote_JSONOutputAndExplicitNamespace(t *testing.T) {
	f := newMachineFixture(t)
	b := &fakeMachineBackend{reply: gateway.MachineCallResult{Status: 200, DurationMs: 9, Body: []byte(`{"ok":true}`)}}
	out, err := remoteRun(t, f, b, "apps", "--json", "--namespace", "apps")
	if err != nil {
		t.Fatal(err)
	}
	var line struct {
		Status int             `json:"status_code"`
		Dur    int64           `json:"duration_ms"`
		Body   json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &line); err != nil || line.Status != 200 || line.Dur != 9 || string(line.Body) != `{"ok":true}` {
		t.Fatalf("output = %q (%v)", out, err)
	}
	if len(b.calls) != 1 || b.calls[0].Namespace != "apps" {
		t.Fatalf("calls = %+v", b.calls)
	}
}

func TestRunRemote_ProviderErrorStatusFailsButStillPrintsTheBody(t *testing.T) {
	f := newMachineFixture(t)
	b := &fakeMachineBackend{reply: gateway.MachineCallResult{Status: 429, Body: []byte("slow down")}}
	out, err := remoteRun(t, f, b, "apps")
	if err == nil || !strings.Contains(err.Error(), "provider answered 429") {
		t.Fatalf("err = %v", err)
	}
	if caExitCode(err) != exitcode.UserError || !strings.Contains(out, "slow down") {
		t.Fatalf("exit %d, output %q", caExitCode(err), out)
	}
}

func TestRunRemote_ListenerRefusalsMapToExitCodes(t *testing.T) {
	cases := []struct {
		name    string
		backend *fakeMachineBackend
		domain  string
		extra   []string
		want    int
		text    string
	}{
		{"cross domain", &fakeMachineBackend{}, "apps", []string{"--namespace", "ops"}, exitcode.SecurityBlock, "cross_domain"},
		{"revoked", &fakeMachineBackend{err: gateway.ErrMachineRevoked}, "apps", nil, exitcode.SecurityBlock, "unauthenticated"},
		{"unknown connection", &fakeMachineBackend{err: gateway.ErrMachineNotFound}, "apps", nil, exitcode.Missing, "not_found"},
		{"backend failure", &fakeMachineBackend{err: os.ErrDeadlineExceeded}, "apps", nil, exitcode.OperationFailed, "call_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMachineFixture(t)
			_, err := remoteRun(t, f, tc.backend, tc.domain, tc.extra...)
			if err == nil || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("err = %v, want %q", err, tc.text)
			}
			if got := caExitCode(err); got != tc.want {
				t.Fatalf("exit %d, want %d", got, tc.want)
			}
		})
	}
}

func TestRunRemote_MalformedNameIsABadRequest(t *testing.T) {
	f := newMachineFixture(t)
	addr, key := f.startListener(t, &fakeMachineBackend{}, "apps")
	err := f.run(t, "run", "bad name", "--action", "list-models", "--remote", addr, "--machine-key", key)
	if err == nil || caExitCode(err) != exitcode.UserError || !strings.Contains(err.Error(), "bad_request") {
		t.Fatalf("err = %v", err)
	}
}

func TestRunRemote_ClientSideRefusals(t *testing.T) {
	f := newMachineFixture(t)
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(garbage, []byte("not a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, key := f.startListener(t, &fakeMachineBackend{}, "apps")
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no machine key", []string{"--remote", "127.0.0.1:1"}, "needs --machine-key"},
		{"bad param", []string{"--remote", "127.0.0.1:1", "--machine-key", key, "--param", "novalue"}, "invalid --param"},
		{"address without port", []string{"--remote", "localhost", "--machine-key", key}, "is not host:port"},
		{"missing key file", []string{"--remote", "127.0.0.1:1", "--machine-key", filepath.Join(dir, "absent.pem")}, "machine key"},
		{"unreadable key file", []string{"--remote", "127.0.0.1:1", "--machine-key", garbage}, "machine key"},
		{"nothing listening", []string{"--remote", "127.0.0.1:1", "--machine-key", key}, "call --remote:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := f.run(t, append([]string{"run", "mach-demo", "--action", "list-models"}, tc.args...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRunRemote_ErrorClassesOfTheClient(t *testing.T) {
	f := newMachineFixture(t)
	_, key := f.startListener(t, &fakeMachineBackend{}, "apps")
	err := f.run(t, "run", "mach-demo", "--action", "x", "--remote", "127.0.0.1:1", "--machine-key", key)
	if got := caExitCode(err); got != exitcode.OperationFailed {
		t.Fatalf("connection refused exit = %d", got)
	}
	err = f.run(t, "run", "mach-demo", "--action", "x", "--remote", "127.0.0.1:1", "--machine-key", filepath.Join(t.TempDir(), "absent"))
	if got := caExitCode(err); got != exitcode.UserError {
		t.Fatalf("missing key file exit = %d", got)
	}
}

func TestRunRemote_ReplyThatIsNotTheListenersAnswer(t *testing.T) {
	f := newMachineFixture(t)
	_, key := f.startListener(t, &fakeMachineBackend{}, "apps")
	for name, tc := range map[string]struct {
		status int
		body   string
		want   string
		code   int
	}{
		"not json":           {http.StatusOK, "not json", "unreadable reply (status 200)", exitcode.OperationFailed},
		"gateway timeout":    {http.StatusGatewayTimeout, `{}`, "Gateway Timeout", exitcode.OperationFailed},
		"error in a 200":     {http.StatusOK, `{"error":{"code":"odd","message":"refused"}}`, "odd: refused", exitcode.OperationFailed},
		"unauthorised":       {http.StatusUnauthorized, `{"error":{"code":"unauthenticated","message":"no"}}`, "unauthenticated: no", exitcode.SecurityBlock},
		"unknown connection": {http.StatusNotFound, `{}`, "Not Found", exitcode.Missing},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			prev := remoteHTTP
			remoteHTTP = func(*tls.Config) *http.Client { return srv.Client() }
			defer func() { remoteHTTP = prev }()
			err := f.run(t, "run", "mach-demo", "--action", "list-models", "--remote", srv.Listener.Addr().String(), "--machine-key", key)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if got := caExitCode(err); got != tc.code {
				t.Fatalf("exit %d, want %d", got, tc.code)
			}
		})
	}
}
