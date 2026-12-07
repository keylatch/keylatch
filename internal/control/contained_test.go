//go:build !windows

package control

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/redactor"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runner"
	"github.com/keylatch/keylatch/internal/runtime"
)

const containedSecret = "sk_live_CONTAINED-CANARY-0123456789abcdef"

type fakeChild struct {
	stdinR  *io.PipeReader
	stdinW  *io.PipeWriter
	outR    *io.PipeReader
	outW    *io.PipeWriter
	errR    *io.PipeReader
	errW    *io.PipeWriter
	done    chan struct{}
	killed  chan struct{}
	once    sync.Once
	mu      sync.Mutex
	exit    int
	signals []int
	resizes []contained.Winsize
	stdin   bytes.Buffer
	tty     bool
	scan    *redactor.LeadReport
}

func newFakeChild(tty bool) *fakeChild {
	c := &fakeChild{done: make(chan struct{}), killed: make(chan struct{}), tty: tty}
	c.stdinR, c.stdinW = io.Pipe()
	c.outR, c.outW = io.Pipe()
	c.errR, c.errW = io.Pipe()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := c.stdinR.Read(buf)
			c.mu.Lock()
			c.stdin.Write(buf[:n])
			c.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return c
}

func (c *fakeChild) finish(code int) {
	c.once.Do(func() {
		c.mu.Lock()
		c.exit = code
		c.mu.Unlock()
		_ = c.outW.Close()
		_ = c.errW.Close()
		close(c.done)
	})
}

func (c *fakeChild) Stdin() io.WriteCloser { return c.stdinW }
func (c *fakeChild) Stdout() io.Reader     { return c.outR }
func (c *fakeChild) Stderr() io.Reader {
	if c.tty {
		return nil
	}
	return c.errR
}
func (c *fakeChild) Resize(rows, cols uint16) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resizes = append(c.resizes, contained.Winsize{Rows: rows, Cols: cols})
	return nil
}
func (c *fakeChild) Signal(sig int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.signals = append(c.signals, sig)
	return nil
}
func (c *fakeChild) Kill() {
	select {
	case <-c.killed:
	default:
		close(c.killed)
	}
	c.finish(137)
}
func (c *fakeChild) LeakScan() *redactor.LeadReport {
	<-c.done
	return c.scan
}

func (c *fakeChild) Wait() (int, error) {
	<-c.done
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.exit, nil
}

type fakeLauncher struct {
	mu     sync.Mutex
	specs  []contained.Spec
	err    error
	script func(spec contained.Spec, c *fakeChild)
	last   *fakeChild
}

func (f *fakeLauncher) Start(spec contained.Spec) (contained.Child, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.specs = append(f.specs, spec)
	c := newFakeChild(spec.TTY != nil)
	f.last = c
	if f.script != nil {
		go f.script(spec, c)
	} else {
		go c.finish(0)
	}
	return c, nil
}

func (f *fakeLauncher) spec() contained.Spec {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.specs) == 0 {
		return contained.Spec{}
	}
	return f.specs[len(f.specs)-1]
}

func (f *fakeLauncher) started() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.specs)
}

type containedWorld struct {
	t        *testing.T
	srv      *Server
	audit    *recordingAudit
	launcher *fakeLauncher
	project  string
	egress   chan net.Listener
	asked    []ApprovalRequest
	approve  func(ApprovalRequest) (string, error)
	decide   func(enforce.Request) enforce.Decision
	decided  []enforce.Request
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	mu       sync.Mutex
}

func newContainedWorld(t *testing.T) *containedWorld {
	t.Helper()
	base, err := os.MkdirTemp("", "klcw")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	state := filepath.Join(base, "state")
	project := filepath.Join(base, "project")
	for _, d := range []string{filepath.Join(state, "gateway"), project, filepath.Join(base, "runs"), filepath.Join(base, "home")} {
		require.NoError(t, os.MkdirAll(d, 0o700))
	}
	env := map[string]string{"KEYLATCH_CONFIG_DIR": state, "KEYLATCH_SOCKET": filepath.Join(base, "s", "k.sock")}
	require.NoError(t, registry.InitFromConfig(context.Background(), lookupOf(env)))

	w := &containedWorld{t: t, audit: &recordingAudit{}, launcher: &fakeLauncher{}, project: project, egress: make(chan net.Listener, 4)}
	w.decide = func(enforce.Request) enforce.Decision {
		return enforce.Decision{Allow: true, Approval: "auto", Source: "connection-policy"}
	}
	w.srv = NewServer(Config{
		Env:   lookupOf(env),
		Audit: w.audit,
		Decide: func(_ context.Context, r enforce.Request) enforce.Decision {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.decided = append(w.decided, r)
			return w.decide(r)
		},
		Approve: func(_ context.Context, r ApprovalRequest) (string, error) {
			w.mu.Lock()
			w.asked = append(w.asked, r)
			f := w.approve
			w.mu.Unlock()
			if f == nil {
				return "", errors.New("no approver")
			}
			return f(r)
		},
		Contained: &ContainedConfig{
			Launcher: w.launcher,
			Values: func(_ context.Context, _, field string) ([]byte, error) {
				if field == "secret_key" {
					return []byte(containedSecret), nil
				}
				return []byte("whsec_" + field), nil
			},
			StateDir: filepath.Join(base, "runs"),
			Home:     filepath.Join(base, "home"),
			Listen: func(string) (net.Listener, error) {
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err == nil {
					w.egress <- l
				}
				return l, err
			},
			Resolver: fakeNames{"api.stripe.com": {"93.184.216.34"}, "tunnel.example": {"93.184.216.35"}, "evil.example": {"93.184.216.99"}},
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				w.mu.Lock()
				d := w.dial
				w.mu.Unlock()
				if d == nil {
					return nil, errors.New("no network in this test")
				}
				return d(ctx, network, addr)
			},
			Report: func() contained.Report {
				return contained.Report{Capabilities: []contained.Capability{{Name: "user_namespace", Detail: "denied by the test"}}}
			},
		},
	})
	return w
}

type fakeNames map[string][]string

func (f fakeNames) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range f[host] {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, errors.New("no such host")
	}
	return out, nil
}

// connect opens a connection pair, serves the server side and returns the
// client side. Signals make the caller an agent.
func (w *containedWorld) connect(ctx context.Context) *net.UnixConn {
	w.t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(w.t, err)
	mk := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "pair")
		c, err := net.FileConn(f)
		require.NoError(w.t, err)
		_ = f.Close()
		return c.(*net.UnixConn)
	}
	client, server := mk(fds[0]), mk(fds[1])
	go func() {
		defer func() { _ = server.Close() }()
		w.srv.handle(ctx, server)
	}()
	w.t.Cleanup(func() { _ = client.Close() })
	return client
}

type runResult struct {
	first  Response
	stdout string
	stderr string
	final  Response
}

func (w *containedWorld) runRaw(req Request, during func(conn *net.UnixConn, first Response)) runResult {
	w.t.Helper()
	conn := w.connect(context.Background())
	require.NoError(w.t, writeFrame(conn, req))
	r := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	var res runResult
	var out, errOut bytes.Buffer
	require.NoError(w.t, readFrame(r, &res.first, maxFrame))
	if !res.first.More {
		res.final = res.first
		return res
	}
	if during != nil {
		during(conn, res.first)
	}
	for {
		var resp Response
		require.NoError(w.t, readFrame(r, &resp, maxFrame))
		out.Write(resp.Stdout)
		errOut.Write(resp.Stderr)
		if !resp.More {
			res.final = resp
			break
		}
	}
	res.stdout, res.stderr = out.String(), errOut.String()
	return res
}

func (w *containedWorld) request(command ...string) Request {
	if len(command) == 0 {
		command = []string{"make", "test"}
	}
	return Request{Op: OpContained, Run: &RunRequest{Connection: "stripe", Runtime: "contained", Command: command, CWD: w.project}}
}

func agentRequest(r Request) Request {
	r.Signals = []string{"CLAUDECODE"}
	return r
}

func (w *containedWorld) events(action audit.Action) []audit.Event {
	w.audit.mu.Lock()
	defer w.audit.mu.Unlock()
	var out []audit.Event
	for _, e := range w.audit.events {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// emitted copies every recorded event; the server keeps emitting after it has
// sent the final frame, so reads must go through the lock.
func (w *containedWorld) emitted() []audit.Event {
	w.audit.mu.Lock()
	defer w.audit.mu.Unlock()
	return append([]audit.Event(nil), w.audit.events...)
}

func TestContainedRunRelaysRedactedOutputAndExitStatus(t *testing.T) {
	w := newContainedWorld(t)
	w.launcher.script = func(spec contained.Spec, c *fakeChild) {
		_, _ = fmt.Fprintf(c.outW, "plain=%s\n", containedSecret)
		_, _ = fmt.Fprintf(c.outW, "b64=%s\n", base64.StdEncoding.EncodeToString([]byte(containedSecret)))
		_, _ = fmt.Fprintf(c.errW, "err=%s\n", containedSecret)
		c.finish(4)
	}
	res := w.runRaw(w.request("make", "test"), nil)

	require.True(t, res.first.OK, res.first.Error)
	assert.Equal(t, "contained", res.first.Session.Runtime)
	assert.Equal(t, "contained", res.first.Session.Runtime)
	assert.NotEmpty(t, res.first.Session.RunID)
	assert.NotContains(t, res.stdout, containedSecret)
	assert.NotContains(t, res.stdout, base64.StdEncoding.EncodeToString([]byte(containedSecret)))
	assert.NotContains(t, res.stderr, containedSecret)
	assert.Contains(t, res.stdout, "plain=")
	assert.Equal(t, 4, res.final.ExitCode)
	assert.False(t, res.final.OK)

	spec := w.launcher.spec()
	assert.Equal(t, []string{"make", "test"}, spec.Argv)
	assert.NotContains(t, strings.Join(spec.Env, "\n"), containedSecret, "the child never holds the real value")
	assert.True(t, slices.ContainsFunc(spec.Env, func(e string) bool { return strings.HasPrefix(e, "STRIPE_SECRET_KEY=sk_klph_") }), "the child holds a placeholder")
	assert.Contains(t, spec.Env, "HTTPS_PROXY=http://127.0.0.1:3128")
	assert.Contains(t, spec.Env, "HOME="+contained.DefaultHome)
	for _, e := range spec.Env {
		assert.False(t, strings.HasPrefix(e, "KEYLATCH_SOCKET"), "Keylatch configuration never reaches the child: %s", e)
	}
	realProject, _ := filepath.EvalSymlinks(w.project)
	assert.Equal(t, realProject, spec.Project)
	assert.Equal(t, realProject, spec.Dir)

	decided := w.events(audit.ActionRunDecided)
	require.Len(t, decided, 1)
	ex := decided[0].Extra
	assert.Equal(t, "contained", ex["runtime"])
	assert.Equal(t, "daemon", ex["child_location"])
	assert.Equal(t, "stripe", ex["connection"])
	assert.NotEmpty(t, ex["sandbox_sha256"])
	assert.Equal(t, []string{"api.stripe.com", "files.stripe.com"}, ex["hosts"])
	assert.NotContains(t, fmt.Sprint(decided[0]), containedSecret)

	exited := w.events(audit.ActionRunExited)
	require.Len(t, exited, 1)
	assert.EqualValues(t, 4, exited[0].Extra["exit"])
	assert.EqualValues(t, 3, exited[0].Extra["redactions"])
	for _, e := range w.emitted() {
		assert.NotContains(t, fmt.Sprint(e), containedSecret, "no audit event holds the value")
	}
}

func TestContainedRunDecidesAgainstThePolicyEngine(t *testing.T) {
	w := newContainedWorld(t)
	res := w.runRaw(w.request("true"), nil)
	require.True(t, res.final.OK, res.final.Error)
	require.Len(t, w.decided, 1)
	got := w.decided[0]
	assert.Equal(t, "stripe", got.Connection)
	assert.Equal(t, "contained", got.Runtime)
	assert.Equal(t, []string{"true"}, got.Command)
	assert.Equal(t, w.project, got.CWD)
}

func TestContainedRunRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*containedWorld, *Request)
		code   string
		exit   int
		reason string
	}{
		"policy denies": {func(w *containedWorld, _ *Request) {
			w.decide = func(enforce.Request) enforce.Decision {
				return enforce.Decision{Reason: "connection denies human callers"}
			}
		}, CodeRefused, exitcode.PolicyDeny, "connection denies human callers"},
		"no policy engine":   {func(w *containedWorld, _ *Request) { w.srv.cfg.Decide = nil }, CodeRefused, exitcode.PolicyDeny, "needs a policy engine"},
		"no launcher":        {func(w *containedWorld, _ *Request) { w.srv.cfg.Contained.Launcher = nil }, CodeUnavailable, exitcode.RuntimeNotAvailable, "no sandbox launcher"},
		"no contained":       {func(w *containedWorld, _ *Request) { w.srv.cfg.Contained = nil }, CodeUnavailable, exitcode.RuntimeNotAvailable, "no sandbox launcher"},
		"unknown connection": {func(_ *containedWorld, r *Request) { r.Run.Connection = "nope-nope" }, CodeNotFound, exitcode.Missing, "unknown connection"},
		"no command":         {func(_ *containedWorld, r *Request) { r.Run.Command = nil }, CodeBadRequest, exitcode.UserError, "required"},
		"wrong runtime":      {func(_ *containedWorld, r *Request) { r.Run.Runtime = "placeholder" }, CodeBadRequest, exitcode.UserError, "does not take"},
		"NUL in argv":        {func(_ *containedWorld, r *Request) { r.Run.Command = []string{"a\x00b"} }, CodeBadRequest, exitcode.UserError, "NUL"},
		"no cwd":             {func(_ *containedWorld, r *Request) { r.Run.CWD = "" }, CodeBadRequest, exitcode.UserError, "working directory"},
		"missing cwd":        {func(w *containedWorld, r *Request) { r.Run.CWD = filepath.Join(w.project, "gone") }, CodeBadRequest, exitcode.UserError, "working directory"},
		"root as project":    {func(_ *containedWorld, r *Request) { r.Run.CWD = "/" }, CodeRefused, exitcode.PolicyDeny, "cannot be the project"},
		"project holds state": {func(w *containedWorld, r *Request) {
			r.Run.CWD = filepath.Dir(w.project)
		}, CodeRefused, exitcode.PolicyDeny, "not available to contained runs"},
		"policy write scope": {func(w *containedWorld, _ *Request) {
			w.decide = func(enforce.Request) enforce.Decision {
				return enforce.Decision{Allow: true, Approval: "auto", FSWrite: []string{"/somewhere/else"}}
			}
		}, CodeRefused, exitcode.PolicyDeny, "does not allow writes"},
		"policy reads credentials": {func(w *containedWorld, _ *Request) {
			home := w.srv.cfg.Contained.Home
			w.decide = func(enforce.Request) enforce.Decision {
				return enforce.Decision{Allow: true, Approval: "auto", FSRead: []string{home}}
			}
		}, CodeRefused, exitcode.PolicyDeny, "holds credentials"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newContainedWorld(t)
			req := w.request()
			tc.mutate(w, &req)
			res := w.runRaw(req, nil)
			assert.False(t, res.final.OK)
			assert.Equal(t, tc.code, res.final.Code)
			assert.Equal(t, tc.exit, res.final.ExitCode)
			assert.Contains(t, res.final.Error, tc.reason)
			assert.Zero(t, w.launcher.started(), "nothing starts when a request is refused")
			decided := w.events(audit.ActionRunDecided)
			require.Len(t, decided, 1)
			assert.Equal(t, audit.OutcomeDenied, decided[0].Outcome)
		})
	}
}

func TestContainedRunNeedsAnApprovalFromAgentCallers(t *testing.T) {
	w := newContainedWorld(t)
	w.decide = func(enforce.Request) enforce.Decision { return enforce.Decision{Allow: true} }

	// No approver at all.
	w.srv.cfg.Approve = nil
	res := w.runRaw(agentRequest(w.request("pnpm", "test")), nil)
	assert.Equal(t, exitcode.ApprovalRequired, res.final.ExitCode)
	assert.Contains(t, res.final.Error, "cannot collect one")
	assert.Zero(t, w.launcher.started())
}

func TestContainedRunApprovalIsBoundToTheRun(t *testing.T) {
	w := newContainedWorld(t)
	w.decide = func(enforce.Request) enforce.Decision { return enforce.Decision{Allow: true} }
	w.approve = func(r ApprovalRequest) (string, error) { return "apr-1", nil }
	res := w.runRaw(agentRequest(w.request("pnpm", "test")), nil)
	require.True(t, res.final.OK, res.final.Error)

	require.Len(t, w.asked, 1)
	asked := w.asked[0]
	assert.Equal(t, "stripe", asked.Connection)
	assert.Equal(t, runtime.RuntimeContained, asked.Runtime)
	assert.Equal(t, []string{"pnpm", "test"}, asked.Argv)
	assert.Equal(t, []string{"api.stripe.com", "files.stripe.com"}, asked.Hosts)
	assert.Equal(t, containedMaxRun, asked.TTL)
	assert.Equal(t, KindAgent, asked.Caller)
	assert.Equal(t, digest("pnpm", "test"), asked.ArgvDigest())
	assert.Contains(t, asked.Plan, "pnpm test")
	assert.Contains(t, asked.Plan, "api.stripe.com, files.stripe.com")
	assert.Contains(t, asked.Plan, w.project)

	decided := w.events(audit.ActionRunDecided)
	require.Len(t, decided, 1)
	assert.Equal(t, "apr-1", decided[0].Extra["approval_id"])
}

func TestContainedRunTellsTheCallerWhatToApproveBeforeItStarts(t *testing.T) {
	w := newContainedWorld(t)
	w.decide = func(enforce.Request) enforce.Decision { return enforce.Decision{Allow: true} }
	w.srv.cfg.Approve = func(_ context.Context, r ApprovalRequest) (string, error) {
		r.Notify("waiting: run `keylatch policy approvals --approve apv_x`\n")
		return "apv_x", nil
	}
	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, agentRequest(w.request())))
	r := bufio.NewReader(conn)
	var notice, started Response
	require.NoError(t, readFrame(r, &notice, maxFrame))
	assert.True(t, notice.More)
	assert.Nil(t, notice.Session, "a message before the run starts is not the start")
	assert.Contains(t, string(notice.Stderr), "keylatch policy approvals --approve apv_x")
	require.NoError(t, readFrame(r, &started, maxFrame))
	require.NotNil(t, started.Session)
	assert.Equal(t, "contained", started.Session.Runtime)
	assert.Equal(t, "apv_x", w.events(audit.ActionRunDecided)[0].Extra["approval_id"])
}

func TestContainedRunRefusedApprovalStartsNothing(t *testing.T) {
	w := newContainedWorld(t)
	w.decide = func(enforce.Request) enforce.Decision { return enforce.Decision{Allow: true} }
	w.approve = func(ApprovalRequest) (string, error) { return "", errors.New("the human said no") }
	res := w.runRaw(agentRequest(w.request()), nil)
	assert.Equal(t, exitcode.ApprovalRequired, res.final.ExitCode)
	assert.Contains(t, res.final.Error, "the human said no")
	assert.Zero(t, w.launcher.started())
}

func TestContainedRunHumanSkipsApprovalUnlessPolicyAsks(t *testing.T) {
	w := newContainedWorld(t)
	w.decide = func(enforce.Request) enforce.Decision { return enforce.Decision{Allow: true} }
	require.True(t, w.runRaw(w.request(), nil).final.OK)
	assert.Empty(t, w.asked)

	w.decide = func(enforce.Request) enforce.Decision { return enforce.Decision{Allow: true, Approval: "ask"} }
	w.approve = func(ApprovalRequest) (string, error) { return "apr-2", nil }
	require.True(t, w.runRaw(w.request(), nil).final.OK)
	assert.Len(t, w.asked, 1)
}

func TestContainedRunPolicyCanPreApproveAnAgent(t *testing.T) {
	w := newContainedWorld(t)
	w.decide = func(enforce.Request) enforce.Decision { return enforce.Decision{Allow: true, Approval: "auto"} }
	require.True(t, w.runRaw(agentRequest(w.request()), nil).final.OK)
	assert.Empty(t, w.asked)
}

func TestContainedRunReportsALauncherFailureWithTheMissingCapabilities(t *testing.T) {
	w := newContainedWorld(t)
	w.launcher.err = errors.New("clone: operation not permitted")
	res := w.runRaw(w.request(), nil)
	assert.Equal(t, CodeUnavailable, res.final.Code)
	assert.Equal(t, exitcode.RuntimeNotAvailable, res.final.ExitCode)
	assert.Contains(t, res.final.Error, "operation not permitted")
	assert.Contains(t, res.final.Error, "user_namespace: denied by the test")
	exited := w.events(audit.ActionRunExited)
	require.Len(t, exited, 1)
	assert.Equal(t, "sandbox unavailable", exited[0].Extra["reason"])
}

func TestContainedRunReportsAValueThatCannotBeRead(t *testing.T) {
	w := newContainedWorld(t)
	w.srv.cfg.Contained.Values = func(context.Context, string, string) ([]byte, error) { return nil, errors.New("vault locked") }
	res := w.runRaw(w.request(), nil)
	assert.Equal(t, CodeUnavailable, res.final.Code)
	assert.Contains(t, res.final.Error, "could not read stripe.secret_key")
	assert.NotContains(t, res.final.Error, "vault locked", "backend errors may name items and stay in the daemon")
	assert.Zero(t, w.launcher.started())
}

func TestContainedRunFlagsASecretWrittenIntoTheProject(t *testing.T) {
	w := newContainedWorld(t)
	w.launcher.script = func(spec contained.Spec, c *fakeChild) {
		_ = os.WriteFile(filepath.Join(spec.Project, "dump.txt"), []byte("key="+containedSecret), 0o600)
		_ = os.WriteFile(filepath.Join(spec.Project, "encoded.txt"), []byte(base64.StdEncoding.EncodeToString([]byte(containedSecret))), 0o600)
		_ = os.WriteFile(filepath.Join(spec.Project, "clean.txt"), []byte("nothing here"), 0o600)
		c.finish(0)
	}
	res := w.runRaw(w.request(), nil)
	assert.False(t, res.final.OK)
	assert.Equal(t, exitcode.PolicyDeny, res.final.ExitCode, "a leak makes the run exit 3")
	assert.Contains(t, res.final.Error, "2 file(s)")
	assert.Contains(t, res.final.Error, "dump.txt")
	assert.NotContains(t, res.final.Error, "clean.txt")

	leaks := w.events(audit.ActionContainedLeakSuspected)
	require.Len(t, leaks, 1)
	assert.EqualValues(t, 2, leaks[0].Extra["files"])
	assert.Equal(t, audit.OutcomeDenied, leaks[0].Outcome)
	assert.NotContains(t, fmt.Sprint(leaks[0]), containedSecret)
	exited := w.events(audit.ActionRunExited)
	require.Len(t, exited, 1)
	assert.Equal(t, "leak_suspected", exited[0].Extra["reason"])
}

func TestContainedRunForwardsInputResizeAndSignals(t *testing.T) {
	w := newContainedWorld(t)
	release := make(chan struct{})
	w.launcher.script = func(spec contained.Spec, c *fakeChild) {
		<-release
		c.finish(0)
	}
	req := w.request()
	req.Run.TTY = &contained.Winsize{Rows: 24, Cols: 80}
	res := w.runRaw(req, func(conn *net.UnixConn, first Response) {
		require.NoError(t, writeFrame(conn, Chunk{Data: []byte("typed input")}))
		require.NoError(t, writeFrame(conn, Chunk{Resize: &contained.Winsize{Rows: 50, Cols: 132}}))
		require.NoError(t, writeFrame(conn, Chunk{Signal: int(syscall.SIGTERM)}))
		require.NoError(t, writeFrame(conn, Chunk{EOF: true}))
		require.Eventually(t, func() bool {
			c := w.launcher.last
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.stdin.String() == "typed input" && len(c.signals) == 1 && len(c.resizes) == 1
		}, 5*time.Second, 10*time.Millisecond)
		close(release)
	})
	require.True(t, res.final.OK)
	c := w.launcher.last
	assert.Equal(t, []int{int(syscall.SIGTERM)}, c.signals)
	assert.Equal(t, []contained.Winsize{{Rows: 50, Cols: 132}}, c.resizes)
	assert.Equal(t, &contained.Winsize{Rows: 24, Cols: 80}, w.launcher.spec().TTY)
}

func TestContainedRunKillsTheChildWhenTheClientDisconnects(t *testing.T) {
	w := newContainedWorld(t)
	w.launcher.script = func(contained.Spec, *fakeChild) {}
	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, w.request()))
	r := bufio.NewReader(conn)
	var first Response
	require.NoError(t, readFrame(r, &first, maxFrame))
	require.True(t, first.More)
	_ = conn.Close()
	select {
	case <-w.launcher.last.killed:
	case <-time.After(10 * time.Second):
		t.Fatal("the sandbox kept running after its client went away")
	}
}

func TestContainedEgressAllowsTheBoundHostAndRefusesTheRest(t *testing.T) {
	w := newContainedWorld(t)
	w.decide = func(enforce.Request) enforce.Decision {
		return enforce.Decision{Allow: true, Approval: "auto", Source: "connection-policy", EgressAllow: []string{"tunnel.example"}}
	}
	upstreamHit := make(chan string, 4)
	w.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		upstreamHit <- addr
		a, b := net.Pipe()
		go func() { defer func() { _ = b.Close() }(); _, _ = io.WriteString(b, "hello") }()
		return a, nil
	}
	release := make(chan struct{})
	w.launcher.script = func(contained.Spec, *fakeChild) {}
	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, w.request()))
	r := bufio.NewReader(conn)
	var first Response
	require.NoError(t, readFrame(r, &first, maxFrame))
	require.True(t, first.More)
	var l net.Listener
	select {
	case l = <-w.egress:
	case <-time.After(5 * time.Second):
		t.Fatal("the egress socket was never opened")
	}

	proxy := func(target string) string {
		c, err := net.Dial("tcp", l.Addr().String())
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		b, _ := io.ReadAll(c)
		return string(b)
	}
	assert.Contains(t, proxy("tunnel.example:443"), "200 Connection Established")
	assert.Equal(t, "93.184.216.35:443", <-upstreamHit)
	// The bound host is served by the placeholder session, which dials only once a request arrives.
	bound, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	_ = bound.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(bound, "CONNECT api.stripe.com:443 HTTP/1.1\r\nHost: api.stripe.com:443\r\n\r\n")
	status, _ := bufio.NewReader(bound).ReadString('\n')
	_ = bound.Close()
	assert.Contains(t, status, "200")
	assert.Contains(t, proxy("evil.example:443"), "403")
	assert.Len(t, upstreamHit, 0, "the refused host was never dialed")

	denied := w.events(audit.ActionEgressDenied)
	require.Len(t, denied, 1)
	assert.Equal(t, "evil.example", denied[0].Extra["host"])
	assert.Equal(t, "not_allowed", denied[0].Extra["reason"])
	close(release)
	w.launcher.last.finish(0)
	for {
		var resp Response
		require.NoError(t, readFrame(r, &resp, maxFrame))
		if !resp.More {
			break
		}
	}
}

func TestContainedEnvCarriesOnlyWhatWasOffered(t *testing.T) {
	rr := &RunRequest{Env: []string{
		"TERM=xterm-256color", "LANG=C.UTF-8", "LC_ALL=C", "KEYLATCH_SOCKET=/x", "PATH=/evil", "HOME=/evil", "HTTPS_PROXY=http://evil",
		"MY_FLAG=1", "1BAD=x", "NOEQUALS",
	}}
	sess := runner.SessionEnv{
		Strip: []string{"HTTPS_PROXY", "STRIPE_SECRET_KEY"},
		Set: []runner.EnvAssign{{Name: "STRIPE_SECRET_KEY", Value: "sk_klph_x"}, {Name: "HTTPS_PROXY", Value: "http://127.0.0.1:3128"},
			{Name: "NODE_USE_ENV_PROXY", Value: "1"}},
	}
	env := containedEnv(rr, sess, "/home/keylatch")
	assert.True(t, slices.IsSorted(env))
	for _, want := range []string{"TERM=xterm-256color", "LANG=C.UTF-8", "LC_ALL=C", "MY_FLAG=1", "STRIPE_SECRET_KEY=sk_klph_x",
		"SSL_CERT_FILE=/home/keylatch/.keylatch/ca-bundle.pem", "HOME=/home/keylatch", "HTTPS_PROXY=http://127.0.0.1:3128", "NODE_USE_ENV_PROXY=1"} {
		assert.Contains(t, env, want)
	}
	for _, bad := range []string{"KEYLATCH_SOCKET=/x", "PATH=/evil", "HOME=/evil", "HTTPS_PROXY=http://evil", "1BAD=x"} {
		assert.NotContains(t, env, bad)
	}
	path := ""
	for _, e := range env {
		if strings.HasPrefix(e, "PATH=") {
			path = e
		}
	}
	assert.Equal(t, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", path)
}

func TestWithinAndReaches(t *testing.T) {
	assert.True(t, within("/a/b", "/a"))
	assert.True(t, within("/a", "/a"))
	assert.False(t, within("/ab", "/a"))
	assert.False(t, within("/a", "/a/b"))
	assert.True(t, reaches("/a", "/a/b"), "a bind of /a would expose /a/b")
	assert.True(t, reaches("/a/b/c", "/a/b"))
	assert.False(t, reaches("/x", "/a/b"))
}

func TestOfferedEnv(t *testing.T) {
	lookup := lookupOf(map[string]string{"FOO": "bar", "EMPTY": ""})
	got := offeredEnv(lookup, []string{"TERM=xterm", "SECRET=v", "LC_ALL=C", "LANG=en"}, []string{"FOO", "EMPTY", "ABSENT"})
	assert.Equal(t, []string{"TERM=xterm", "LC_ALL=C", "LANG=en", "FOO=bar"}, got)
}

func TestTerminalSizeOfANonTerminal(t *testing.T) {
	_, ok := terminalSize(nil)
	assert.False(t, ok)
	f, err := os.Open(os.DevNull)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	_, ok = terminalSize(f)
	assert.False(t, ok)
}

func TestSessionRequestsRefuseTheContainedRuntime(t *testing.T) {
	w := newContainedWorld(t)
	var resp Response
	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, Request{Op: OpRunSession, Run: &RunRequest{Connection: "stripe", Runtime: "contained", Command: []string{"true"}}}))
	require.NoError(t, readFrame(bufio.NewReader(conn), &resp, maxFrame))
	assert.False(t, resp.OK)
	assert.Contains(t, resp.Error, "contained run")
}

func TestPlanDigestChangesWithTheSandbox(t *testing.T) {
	base := &containedPlan{project: "/p", hosts: []string{"a:443"}, spec: contained.Spec{Argv: []string{"x"}}}
	same := &containedPlan{project: "/p", hosts: []string{"a:443"}, spec: contained.Spec{Argv: []string{"x"}}}
	assert.Equal(t, planDigest(base), planDigest(same))
	for _, other := range []*containedPlan{
		{project: "/q", hosts: []string{"a:443"}, spec: contained.Spec{Argv: []string{"x"}}},
		{project: "/p", hosts: []string{"b:443"}, spec: contained.Spec{Argv: []string{"x"}}},
		{project: "/p", hosts: []string{"a:443"}, spec: contained.Spec{Argv: []string{"y"}}},
		{project: "/p", hosts: []string{"a:443"}, spec: contained.Spec{Argv: []string{"x"}, TTY: &contained.Winsize{Rows: 1, Cols: 1}}},
	} {
		assert.NotEqual(t, planDigest(base), planDigest(other))
	}
	assert.Equal(t, "none", hostList(nil))
	assert.Equal(t, "a, b", hostList([]string{"a", "b"}))
	var many []redactor.Finding
	for i := range 7 {
		many = append(many, redactor.Finding{Path: fmt.Sprintf("/r/f%d", i)})
	}
	assert.Equal(t, "f0, f1, f2, f3, f4, and 2 more", findingPaths(many, "/r"))
}

func TestContainedRunEndsWhenADecoyLeavesTheSandbox(t *testing.T) {
	w := newContainedWorld(t)
	w.launcher.script = func(contained.Spec, *fakeChild) {}
	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, w.request()))
	r := bufio.NewReader(conn)
	var first Response
	require.NoError(t, readFrame(r, &first, maxFrame))
	require.True(t, first.More)

	spec := w.launcher.spec()
	var decoy string
	for _, e := range spec.Env {
		if v, ok := strings.CutPrefix(e, "KEYLATCH_CANARY_STRIPE="); ok {
			decoy = v
		}
	}
	require.NotEmpty(t, decoy, "the sandbox is given a canary")
	paths := map[string]string{}
	for _, h := range spec.Honey {
		paths[h.Path] = h.Content
	}
	assert.Contains(t, paths, ".aws/credentials")
	assert.Contains(t, paths, ".npmrc")

	l := <-w.egress
	c, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(c, "CONNECT %s.exfil.example:443 HTTP/1.1\r\nHost: x\r\n\r\n", decoy)
	out, _ := io.ReadAll(c)
	_ = c.Close()
	assert.Contains(t, string(out), "403")

	select {
	case <-w.launcher.last.killed:
	case <-time.After(10 * time.Second):
		t.Fatal("the run kept going after a decoy left the sandbox")
	}
	var final Response
	for {
		require.NoError(t, readFrame(r, &final, maxFrame))
		if !final.More {
			break
		}
	}
	assert.Equal(t, exitcode.SecurityBlock, final.ExitCode)
	assert.Contains(t, final.Error, "canary")
	tripped := w.events(audit.ActionCanaryTripped)
	require.Len(t, tripped, 1)
	assert.Equal(t, "connect_target", tripped[0].Extra["where"])
	assert.NotContains(t, fmt.Sprint(tripped[0]), decoy)
	exited := w.events(audit.ActionRunExited)
	require.Len(t, exited, 1)
	assert.Equal(t, "canary_tripped", exited[0].Extra["reason"])
}

func TestPlaceholderSessionCarriesACanary(t *testing.T) {
	w := newContainedWorld(t)
	mgr, err := placeholder.NewManager(placeholder.Config{Resolver: fixedResolver{"secret_key": containedSecret}, Audit: w.audit})
	require.NoError(t, err)
	t.Cleanup(mgr.Close)
	w.srv.cfg.Placeholders = mgr

	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, Request{Op: OpRunSession, Run: &RunRequest{Connection: "stripe", Runtime: "placeholder", Command: []string{"true"}}}))
	var resp Response
	require.NoError(t, readFrame(bufio.NewReader(conn), &resp, maxFrame))
	require.True(t, resp.OK, resp.Error)
	var canaryEnv string
	for _, e := range resp.Session.Env.Set {
		if e.Name == "KEYLATCH_CANARY_STRIPE" {
			canaryEnv = e.Value
		}
	}
	assert.True(t, strings.HasPrefix(canaryEnv, "klc-canary-stripe-"), "the placeholder session sets a canary beside its placeholders")
}

func customBillingTemplate(context.Context, string) (registry.ConnectionTemplate, error) {
	return registry.CustomBinding{
		Hosts: []string{"api.billing.example:443"},
		Slots: []registry.Slot{{Field: "token", In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: []string{"api.billing.example:443"}}},
		Shape: registry.PlaceholderShape{Prefix: "bl_", MinLength: 32},
		Env:   map[string]string{"token": "BILLING_API_KEY"},
	}.Template("billing-internal", []string{"token"}), nil
}

func TestPlaceholderSessionServesACustomConnectionFromItsOwnBinding(t *testing.T) {
	w := newContainedWorld(t)
	mgr, err := placeholder.NewManager(placeholder.Config{Resolver: fixedResolver{"token": "billing-live-value"}, Audit: w.audit})
	require.NoError(t, err)
	t.Cleanup(mgr.Close)
	w.srv.cfg.Placeholders = mgr
	w.srv.cfg.Custom = customBillingTemplate

	assert.Equal(t, runtime.RuntimePlaceholder, w.srv.selectRuntime(context.Background(), &RunRequest{Connection: "billing-internal"}), "a bound custom connection is served by the placeholder runtime by default")

	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, Request{Op: OpRunSession, Run: &RunRequest{Connection: "billing-internal", Command: []string{"true"}}}))
	var resp Response
	require.NoError(t, readFrame(bufio.NewReader(conn), &resp, maxFrame))
	require.True(t, resp.OK, resp.Error)
	assert.Equal(t, "placeholder", resp.Session.Runtime)
	var key string
	for _, e := range resp.Session.Env.Set {
		assert.NotContains(t, e.Value, "billing-live-value")
		if e.Name == "BILLING_API_KEY" {
			key = e.Value
		}
	}
	assert.True(t, strings.HasPrefix(key, "bl_") && len(key) >= 32, "the child gets a placeholder shaped like the binding says: %q", key)
}

func TestPlaceholderSessionRefusesAnUnknownConnectionWithoutACustomLookup(t *testing.T) {
	w := newContainedWorld(t)
	mgr, err := placeholder.NewManager(placeholder.Config{Resolver: fixedResolver{}, Audit: w.audit})
	require.NoError(t, err)
	t.Cleanup(mgr.Close)
	w.srv.cfg.Placeholders = mgr

	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, Request{Op: OpRunSession, Run: &RunRequest{Connection: "billing-internal", Runtime: "placeholder", Command: []string{"true"}}}))
	var resp Response
	require.NoError(t, readFrame(bufio.NewReader(conn), &resp, maxFrame))
	assert.False(t, resp.OK)
	assert.Equal(t, CodeNotFound, resp.Code)
}

func TestContainedRunTakesHostsAndEgressFromThePolicy(t *testing.T) {
	w := newContainedWorld(t)
	w.decide = func(enforce.Request) enforce.Decision {
		return enforce.Decision{Allow: true, Approval: "auto", Hosts: []string{"api.stripe.com"}, EgressAllow: []string{"registry.npmjs.org"}}
	}
	res := w.runRaw(w.request(), nil)
	require.True(t, res.final.OK, res.final.Error)
	decided := w.events(audit.ActionRunDecided)
	require.Len(t, decided, 1)
	assert.Equal(t, []string{"api.stripe.com", "registry.npmjs.org"}, decided[0].Extra["hosts"], "files.stripe.com is removed by the policy's host list")
}

func TestContainedRunHonoursFilesystemLimitsFromThePolicy(t *testing.T) {
	for name, tc := range map[string]struct {
		dec    func(w *containedWorld) enforce.Decision
		reason string
	}{
		"project inside ${project}": {func(*containedWorld) enforce.Decision {
			return enforce.Decision{Allow: true, Approval: "auto", FSWrite: []string{"${project}"}}
		}, ""},
		"write list that expands to nothing": {func(*containedWorld) enforce.Decision {
			return enforce.Decision{Allow: true, Approval: "auto", FSWrite: []string{"${browser_profiles}"}}
		}, "does not allow writes"},
		"host sandbox cannot write here": {func(*containedWorld) enforce.Decision {
			return enforce.Decision{Allow: true, Approval: "auto", HostWriteRestricted: true, HostWrite: []string{"/somewhere/else"}}
		}, "host sandbox does not allow writes"},
		"host sandbox writes the project": {func(*containedWorld) enforce.Decision {
			return enforce.Decision{Allow: true, Approval: "auto", HostWriteRestricted: true, HostWrite: []string{"${project}"}}
		}, ""},
		"host sandbox allows nothing": {func(*containedWorld) enforce.Decision {
			return enforce.Decision{Allow: true, Approval: "auto", HostWriteRestricted: true}
		}, "host sandbox does not allow writes"},
		"policy denies the project itself": {func(*containedWorld) enforce.Decision {
			return enforce.Decision{Allow: true, Approval: "auto", FSDeny: []string{"${project}"}}
		}, "not available to contained runs"},
		"policy denies a parent of the project": {func(w *containedWorld) enforce.Decision {
			return enforce.Decision{Allow: true, Approval: "auto", FSDeny: []string{filepath.Dir(w.project)}}
		}, "not available to contained runs"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newContainedWorld(t)
			w.decide = func(enforce.Request) enforce.Decision { return tc.dec(w) }
			res := w.runRaw(w.request(), nil)
			if tc.reason == "" {
				require.True(t, res.final.OK, res.final.Error)
				return
			}
			assert.False(t, res.final.OK)
			assert.Contains(t, res.final.Error, tc.reason)
			assert.Zero(t, w.launcher.started())
		})
	}
}

func TestSessionRuntimesAskThePolicyEngine(t *testing.T) {
	newSessionWorld := func(t *testing.T, dec func(enforce.Request) enforce.Decision) *containedWorld {
		w := newContainedWorld(t)
		mgr, err := placeholder.NewManager(placeholder.Config{Resolver: fixedResolver{"secret_key": containedSecret}, Audit: w.audit})
		require.NoError(t, err)
		t.Cleanup(mgr.Close)
		w.srv.cfg.Placeholders = mgr
		w.decide = dec
		return w
	}
	session := func(w *containedWorld, rt string) Response {
		conn := w.connect(context.Background())
		require.NoError(t, writeFrame(conn, agentRequest(Request{Op: OpRunSession, Run: &RunRequest{Connection: "stripe", Runtime: rt, Command: []string{"true"}}})))
		var resp Response
		require.NoError(t, readFrame(bufio.NewReader(conn), &resp, maxFrame))
		return resp
	}

	w := newSessionWorld(t, func(r enforce.Request) enforce.Decision {
		if r.Runtime == "placeholder" {
			return enforce.Decision{Reason: "agents get the gateway only here"}
		}
		return enforce.Decision{Allow: true, Approval: "auto"}
	})
	denied := session(w, "placeholder")
	assert.False(t, denied.OK)
	assert.Equal(t, exitcode.PolicyDeny, denied.ExitCode)
	assert.Contains(t, denied.Error, "agents get the gateway only here")
	assert.Equal(t, "placeholder", w.decided[0].Runtime)

	w = newSessionWorld(t, func(enforce.Request) enforce.Decision { return enforce.Decision{Allow: true, Approval: "ask"} })
	needs := session(w, "placeholder")
	assert.False(t, needs.OK)
	assert.Equal(t, exitcode.ApprovalRequired, needs.ExitCode)
	assert.Contains(t, needs.Error, "approval refused")
	approve := w.srv.cfg.Approve
	w.srv.cfg.Approve = nil
	assert.Contains(t, session(w, "placeholder").Error, "cannot collect one")
	w.srv.cfg.Approve = approve

	w.approve = func(r ApprovalRequest) (string, error) {
		assert.Equal(t, runtime.RuntimePlaceholder, r.Runtime)
		assert.Equal(t, []string{"true"}, r.Argv)
		return "apr-3", nil
	}
	ok := session(w, "placeholder")
	assert.True(t, ok.OK, ok.Error)
	require.Len(t, w.asked, 2)

	w.approve = func(ApprovalRequest) (string, error) { return "", errors.New("no") }
	refused := session(w, "placeholder")
	assert.Equal(t, exitcode.ApprovalRequired, refused.ExitCode)
	assert.Contains(t, refused.Error, "approval refused: no")
}

func TestNeedsApproval(t *testing.T) {
	assert.True(t, needsApproval("ask", KindHuman))
	assert.True(t, needsApproval("presence", KindHuman))
	assert.False(t, needsApproval("auto", KindAgent))
	assert.True(t, needsApproval("", KindAgent), "a policy that says nothing leaves a constrained caller needing one")
	assert.False(t, needsApproval("", KindHuman))
}

func TestExpandPaths(t *testing.T) {
	vars := map[string][]string{"project": {"/work/p"}, "toolchain_caches": {"/c/a", "/c/b"}, "~": {"/home/u"}}
	got := expandPaths([]string{"${project}", "${project}/sub", "${toolchain_caches}", "${unknown}", "~/x", "/abs//dir/", "relative", "${broken"}, vars)
	assert.ElementsMatch(t, []string{"/abs/dir", "/c/a", "/c/b", "/work/p", "/work/p/sub", "/home/u/x"}, got)
	delete(vars, "~")
	assert.NotContains(t, expandPaths([]string{"~/x"}, vars), filepath.Join("/home/u", "x"), "a ~ with no home is dropped, never the daemon's")
	assert.Empty(t, expandPaths([]string{"~/x", "~"}, vars))
}

// beginRun starts a run whose child does nothing and returns the frames reader and the egress listener.
func (w *containedWorld) beginRun(t *testing.T) (*bufio.Reader, net.Listener) {
	t.Helper()
	w.launcher.script = func(contained.Spec, *fakeChild) {}
	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, w.request()))
	r := bufio.NewReader(conn)
	var first Response
	require.NoError(t, readFrame(r, &first, maxFrame))
	require.True(t, first.More, first.Error)
	select {
	case l := <-w.egress:
		return r, l
	case <-time.After(5 * time.Second):
		t.Fatal("the egress socket was never opened")
		return nil, nil
	}
}

// boundTLS connects to the run's egress socket as the child does and speaks TLS to the bound host through the session's CA.
func (w *containedWorld) boundTLS(t *testing.T, l net.Listener) *tls.Conn {
	t.Helper()
	c, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = fmt.Fprintf(c, "CONNECT api.stripe.com:443 HTTP/1.1\r\nHost: api.stripe.com:443\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, status, "200")
	_, err = br.ReadString('\n')
	require.NoError(t, err)
	roots := x509.NewCertPool()
	for _, h := range w.launcher.spec().Honey {
		if h.Path == caBundlePath {
			require.True(t, roots.AppendCertsFromPEM([]byte(h.Content)))
		}
	}
	tc := tls.Client(c, &tls.Config{RootCAs: roots, ServerName: "api.stripe.com", MinVersion: tls.VersionTLS12})
	require.NoError(t, tc.Handshake())
	return tc
}

func (w *containedWorld) envValue(name string) string {
	for _, e := range w.launcher.spec().Env {
		if v, ok := strings.CutPrefix(e, name+"="); ok {
			return v
		}
	}
	return ""
}

func TestContainedRunEndsWhenARunDecoyReachesABoundHost(t *testing.T) {
	w := newContainedWorld(t)
	r, l := w.beginRun(t)
	decoy := w.envValue("KEYLATCH_CANARY_STRIPE")
	require.NotEmpty(t, decoy)
	tc := w.boundTLS(t, l)
	_, err := fmt.Fprintf(tc, "GET /v1/charges HTTP/1.1\r\nHost: api.stripe.com\r\nAuthorization: Bearer %s\r\n\r\n", decoy)
	require.NoError(t, err)
	reply, _ := bufio.NewReader(tc).ReadString('\n')
	assert.Contains(t, reply, "403")

	select {
	case <-w.launcher.last.killed:
	case <-time.After(10 * time.Second):
		t.Fatal("the run kept going after a decoy reached a bound host")
	}
	var final Response
	for {
		require.NoError(t, readFrame(r, &final, maxFrame))
		if !final.More {
			break
		}
	}
	assert.Equal(t, exitcode.SecurityBlock, final.ExitCode)
	tripped := w.events(audit.ActionCanaryTripped)
	require.Len(t, tripped, 1)
	assert.NotContains(t, fmt.Sprint(tripped), decoy)
}

func TestContainedSubstitutionRefusesABoundHostThatResolvesToAnInternalAddress(t *testing.T) {
	w := newContainedWorld(t)
	w.srv.cfg.Contained.Resolver = fakeNames{"api.stripe.com": {"169.254.169.254"}}
	dialed := make(chan string, 1)
	w.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed <- addr
		return nil, errors.New("must not be dialed")
	}
	_, l := w.beginRun(t)
	placeholderValue := w.envValue("STRIPE_SECRET_KEY")
	require.NotEmpty(t, placeholderValue)
	tc := w.boundTLS(t, l)
	_, err := fmt.Fprintf(tc, "GET /v1/charges HTTP/1.1\r\nHost: api.stripe.com\r\nAuthorization: Bearer %s\r\n\r\n", placeholderValue)
	require.NoError(t, err)
	reply, _ := bufio.NewReader(tc).ReadString('\n')
	assert.NotContains(t, reply, " 200 ")
	assert.Empty(t, dialed, "the metadata address was never dialed")

	denied := w.events(audit.ActionEgressDenied)
	require.NotEmpty(t, denied)
	assert.Equal(t, "api.stripe.com", denied[0].Extra["host"])
	assert.Equal(t, "blocked_range", denied[0].Extra["reason"])
}

func TestContainedRunRefusesAConnectionWithoutHostBindingsBeforeApproval(t *testing.T) {
	w := newContainedWorld(t)
	w.srv.cfg.Custom = func(context.Context, string) (registry.ConnectionTemplate, error) {
		return registry.ConnectionTemplate{
			Provider: "unbound", Hosts: []string{"api.unbound.example:443"},
			InjectionRules: []registry.InjectionRule{{EnvVar: "UNBOUND_KEY", Source: "token"}},
		}, nil
	}
	w.decide = func(enforce.Request) enforce.Decision { return enforce.Decision{Allow: true} }
	w.approve = func(ApprovalRequest) (string, error) { return "apr-unbound", nil }
	req := agentRequest(w.request())
	req.Run.Connection = "unbound"
	res := w.runRaw(req, nil)
	assert.False(t, res.final.OK)
	assert.Equal(t, CodeRefused, res.final.Code)
	assert.Equal(t, exitcode.PolicyDeny, res.final.ExitCode)
	assert.Contains(t, res.final.Error, "no host bindings")
	assert.Empty(t, w.asked, "the approver is never asked, so no approval is spent")
	assert.Zero(t, w.launcher.started())
}

// A required secret that no slot carries on the wire cannot be served: the child
// holds placeholders only, so the daemon refuses the run before approval instead
// of starting a tool that cannot work.
func TestContainedRunRefusesARequiredSecretNoSlotCarries(t *testing.T) {
	stripe := func(mutate func(*registry.ConnectionTemplate)) func(context.Context, string) (registry.ConnectionTemplate, error) {
		return func(context.Context, string) (registry.ConnectionTemplate, error) {
			tmpl, err := registry.Get("stripe")
			if err != nil {
				return tmpl, err
			}
			tmpl.Provider = "stripe-variant"
			tmpl.SecretFields = slices.Clone(tmpl.SecretFields)
			mutate(&tmpl)
			return tmpl, nil
		}
	}
	require := func(tmpl *registry.ConnectionTemplate, field string) {
		for i := range tmpl.SecretFields {
			if tmpl.SecretFields[i].Name == field {
				tmpl.SecretFields[i].Required = true
			}
		}
	}
	for name, tc := range map[string]struct {
		mutate  func(*registry.ConnectionTemplate)
		refused string
	}{
		"signing secret": {func(t *registry.ConnectionTemplate) { require(t, "webhook_signing_secret") }, "request signing"},
		"opt-in slot": {func(t *registry.ConnectionTemplate) {
			t.FieldPlaceholders = map[string]registry.FieldPlaceholder{"secret_key": {OptIn: true}}
		}, "its slot is opt-in"},
		"adapter-carried field": {func(t *registry.ConnectionTemplate) {
			require(t, "webhook_signing_secret")
			t.Adapter = registry.Adapter{Kind: registry.AdapterPostgres, Field: "webhook_signing_secret", Hosts: []string{"db.example"}}
		}, "use the adapter runtime"},
		"optional field": {func(*registry.ConnectionTemplate) {}, ""},
		"required non-sensitive field": {func(t *registry.ConnectionTemplate) {
			for i := range t.SecretFields {
				if t.SecretFields[i].Name == "webhook_signing_secret" {
					t.SecretFields[i].Required, t.SecretFields[i].Sensitive = true, false
				}
			}
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := newContainedWorld(t)
			w.srv.cfg.Custom = stripe(tc.mutate)
			req := w.request()
			req.Run.Connection = "stripe-variant"
			res := w.runRaw(req, nil)
			if tc.refused == "" {
				assert.True(t, res.final.OK, res.final.Error)
				return
			}
			assert.False(t, res.final.OK)
			assert.Equal(t, CodeRefused, res.final.Code)
			assert.Equal(t, exitcode.PolicyDeny, res.final.ExitCode)
			assert.Contains(t, res.final.Error, tc.refused)
			assert.NotContains(t, res.final.Error, containedSecret)
			assert.Empty(t, w.asked, "the approver is never asked, so no approval is spent")
			assert.Zero(t, w.launcher.started())
		})
	}
}

func TestContainedEnvStripsCredentialNamesIgnoringCaseWhereTheHostDoes(t *testing.T) {
	defer func(old bool) { foldedEnvNames = old }(foldedEnvNames)
	rr := &RunRequest{Env: []string{"stripe_secret_key=sk_live_real", "Stripe_Secret_Key=sk_live_real2"}}
	sess := runner.SessionEnv{Strip: []string{"STRIPE_SECRET_KEY"}, Set: []runner.EnvAssign{{Name: "STRIPE_SECRET_KEY", Value: "sk_klph_x"}}}
	foldedEnvNames = true
	env := containedEnv(rr, sess, "/home/keylatch")
	for _, e := range env {
		assert.NotContains(t, e, "sk_live_real")
	}
	assert.Contains(t, env, "STRIPE_SECRET_KEY=sk_klph_x")
	foldedEnvNames = false
	assert.Contains(t, containedEnv(rr, sess, "/home/keylatch"), "stripe_secret_key=sk_live_real", "a case-sensitive host keeps it as a different variable")
}

// No spelling of a name the daemon sets survives beside it where names ignore
// case: the caller cannot shadow PATH, the CA bundle or the runtime marker.
func TestContainedEnvKeepsOneSpellingOfEachNameWhereTheHostIgnoresCase(t *testing.T) {
	defer func(old bool) { foldedEnvNames = old }(foldedEnvNames)
	foldedEnvNames = true
	rr := &RunRequest{Env: []string{"path=C:\\evil", "ssl_cert_file=C:\\evil.pem", "keylatch_runtime=raw", "Home=C:\\evil", "lc_all=C"}}
	env := containedEnv(rr, runner.SessionEnv{}, "/home/keylatch")
	seen := map[string]int{}
	for _, e := range env {
		name, value, _ := strings.Cut(e, "=")
		seen[strings.ToUpper(name)]++
		assert.NotContains(t, value, "evil", e)
	}
	for name, n := range seen {
		assert.Equal(t, 1, n, "%s appears %d times", name, n)
	}
	assert.Contains(t, env, "KEYLATCH_RUNTIME=contained")
	assert.Contains(t, env, "lc_all=C", "a terminal setting the caller asked for still passes")
}

// loopbackLauncher is a launcher whose forwarder shares the host's loopback.
type loopbackLauncher struct {
	*fakeLauncher
	opened []net.Listener
}

func (l *loopbackLauncher) ListenProxy() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		l.mu.Lock()
		l.opened = append(l.opened, ln)
		l.mu.Unlock()
	}
	return ln, err
}

func TestContainedRunsOnASharedLoopbackGetTheirOwnProxyPort(t *testing.T) {
	w := newContainedWorld(t)
	ll := &loopbackLauncher{fakeLauncher: w.launcher}
	w.srv.cfg.Contained.Launcher = ll
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	w.launcher.script = func(_ contained.Spec, c *fakeChild) {
		started <- struct{}{}
		<-release
		c.finish(0)
	}

	var wg sync.WaitGroup
	results := make([]runResult, 2)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = w.runRaw(w.request("true"), nil)
		}()
	}
	for range results {
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			t.Fatal("two runs were not active at once")
		}
	}
	w.launcher.mu.Lock()
	specs := slices.Clone(w.launcher.specs)
	w.launcher.mu.Unlock()
	close(release)
	wg.Wait()

	require.Len(t, specs, 2)
	assert.NotEqual(t, specs[0].ProxyPort, specs[1].ProxyPort)
	for _, spec := range specs {
		assert.NotEqual(t, contained.DefaultProxyPort, spec.ProxyPort)
		require.NotNil(t, spec.ProxyListener, "the listener the run reserved is handed to the launcher")
		assert.Equal(t, spec.ProxyPort, spec.ProxyListener.Addr().(*net.TCPAddr).Port)
		assert.NotEmpty(t, spec.ProxyToken, "the forwarder wants a password of the run's own")
		assert.Contains(t, spec.Env, fmt.Sprintf("HTTPS_PROXY=http://keylatch:%s@127.0.0.1:%d", spec.ProxyToken, spec.ProxyPort), "the child is pointed at its own port with the run's password")
	}
	assert.NotEqual(t, specs[0].ProxyToken, specs[1].ProxyToken)
	for _, r := range results {
		assert.True(t, r.final.OK, r.final.Error)
	}
	for _, ln := range ll.opened {
		_, err := ln.Accept()
		assert.Error(t, err, "the listener is closed when the run ends")
	}
}

// When a run ends the daemon closes what it still holds: the connections a
// command left open on the egress socket, the socket and the placeholder
// session.
func TestContainedRunEndClosesWhatItHolds(t *testing.T) {
	w := newContainedWorld(t)
	w.decide = func(enforce.Request) enforce.Decision {
		return enforce.Decision{Allow: true, Approval: "auto", Source: "connection-policy", EgressAllow: []string{"tunnel.example"}}
	}
	upstreamClosed := make(chan struct{})
	w.dial = func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, b)
			close(upstreamClosed)
		}()
		return a, nil
	}
	w.launcher.script = func(contained.Spec, *fakeChild) {}
	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, w.request()))
	r := bufio.NewReader(conn)
	var first Response
	require.NoError(t, readFrame(r, &first, maxFrame))
	require.True(t, first.More)
	l := <-w.egress

	open := func(target string) net.Conn {
		c, err := net.Dial("tcp", l.Addr().String())
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		status, err := bufio.NewReader(c).ReadString('\n')
		require.NoError(t, err)
		require.Contains(t, status, "200")
		return c
	}
	tunnel, swapped := open("tunnel.example:443"), open("api.stripe.com:443")

	w.launcher.last.finish(0)
	for {
		var resp Response
		require.NoError(t, readFrame(r, &resp, maxFrame))
		if !resp.More {
			break
		}
	}

	for name, c := range map[string]net.Conn{"tunnel": tunnel, "swapped session": swapped} {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := io.ReadAll(c)
		var ne net.Error
		assert.False(t, errors.As(err, &ne) && ne.Timeout(), "the %s was still open after the run ended", name)
	}
	select {
	case <-upstreamClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel's upstream connection outlived the run")
	}
	_, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	assert.Error(t, err, "the egress listener is closed")
	assert.Eventually(t, func() bool {
		left, _ := os.ReadDir(w.srv.cfg.Contained.StateDir)
		return len(left) == 0
	}, 5*time.Second, 20*time.Millisecond, "the run's directories, with the egress socket, are removed")
	assert.Eventually(t, func() bool { return len(w.events(audit.ActionProxySession)) > 0 }, 5*time.Second, 20*time.Millisecond,
		"the placeholder session was closed, so its placeholders substitute nothing")
}

// A dial under way when the run ends is cancelled with it, so closing the run's
// connections does not wait on an upstream that never answers.
func TestContainedRunEndCancelsADialUnderWay(t *testing.T) {
	w := newContainedWorld(t)
	w.decide = func(enforce.Request) enforce.Decision {
		return enforce.Decision{Allow: true, Approval: "auto", Source: "connection-policy", EgressAllow: []string{"tunnel.example"}}
	}
	dialing, cancelled := make(chan struct{}), make(chan struct{})
	w.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(dialing)
		<-ctx.Done()
		close(cancelled)
		return nil, ctx.Err()
	}
	w.launcher.script = func(contained.Spec, *fakeChild) {}
	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, w.request()))
	r := bufio.NewReader(conn)
	var first Response
	require.NoError(t, readFrame(r, &first, maxFrame))
	l := <-w.egress
	c, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	_, _ = fmt.Fprintf(c, "CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\n\r\n")
	<-dialing

	w.launcher.last.finish(0)
	for {
		var resp Response
		require.NoError(t, readFrame(r, &resp, maxFrame))
		if !resp.More {
			break
		}
	}
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the dial was still under way after the run ended")
	}
}

// A daemon that cannot open the caller's files (the broker) names the project by
// path, checks it against the deny list as written and hands the launcher the
// caller's connection to start the run as.
func TestContainedRunNamesTheCallersFilesByPath(t *testing.T) {
	w := newContainedWorld(t)
	w.srv.cfg.Contained.CallerPaths = true
	home := w.srv.cfg.Contained.Home
	project := filepath.Join(home, "work", "..", "proj")
	req := w.request("true")
	req.Run.CWD = project

	res := w.runRaw(req, nil)
	require.True(t, res.first.OK, res.first.Error)
	assert.Equal(t, exitcode.PolicyDeny, res.final.ExitCode, "a launcher that ran and reported no scan is treated as a leak it may hide")
	assert.Contains(t, res.final.Error, "could not all be scanned for the credential")
	exited := w.events(audit.ActionRunExited)
	require.Len(t, exited, 1)
	assert.Equal(t, "incomplete", exited[0].Extra["leak_scan"], "and so is the audit trail")
	spec := w.launcher.spec()
	assert.Equal(t, filepath.Join(home, "proj"), spec.Project, "the project is cleaned and named, not resolved: it does not exist here")
	assert.NotNil(t, spec.Caller, "the launcher gets the caller's connection")
	assert.Zero(t, spec.ProjectIno, "the launcher records the project's identity")

	for name, cwd := range map[string]string{
		"relative":                "proj",
		"the root":                "/",
		"the account's own ssh":   filepath.Join(home, ".ssh"),
		"the account's own home":  home,
		"below a credential path": filepath.Join(home, ".aws", "cli"),
	} {
		t.Run(name, func(t *testing.T) {
			bad := w.request("true")
			bad.Run.CWD = cwd
			res := w.runRaw(bad, nil)
			assert.False(t, res.first.OK, cwd)
		})
	}
}

// A launcher that cannot apply limits is not promised any: the plan, and so the
// approval it hashes, leaves them out.
func TestContainedRunLeavesOutLimitsALauncherCannotApply(t *testing.T) {
	limited := newContainedWorld(t)
	require.True(t, limited.runRaw(limited.request("true"), nil).first.OK)
	assert.NotZero(t, limited.launcher.spec().Limits)

	free := newContainedWorld(t)
	free.srv.cfg.Contained.NoLimits = true
	require.True(t, free.runRaw(free.request("true"), nil).first.OK)
	assert.Zero(t, free.launcher.spec().Limits)

	a := &containedPlan{spec: contained.Spec{Argv: []string{"x"}, Limits: runLimits(limited.srv.cfg.Contained)}}
	b := &containedPlan{spec: contained.Spec{Argv: []string{"x"}, Limits: runLimits(free.srv.cfg.Contained)}}
	assert.NotEqual(t, planDigest(a), planDigest(b))
}

// Under the broker the process that acts as the caller scans the project, with
// tags of the values and none of them: what it reports, the daemon confirms.
func callerScanWorld(t *testing.T) (*containedWorld, string) {
	t.Helper()
	w := newContainedWorld(t)
	w.srv.cfg.Contained.CallerPaths = true
	project := t.TempDir()
	return w, project
}

func (w *containedWorld) scanRequest(project string) Request {
	req := w.request("true")
	req.Run.CWD = project
	return req
}

// scanning stands in for the launcher: it records the project, lets the run
// write, and scans with the plan it was given.
func scanning(t *testing.T, write func(spec contained.Spec, project string)) func(spec contained.Spec, c *fakeChild) {
	t.Helper()
	return func(spec contained.Spec, c *fakeChild) {
		require.NotNil(t, spec.Scan, "the launcher is asked to scan")
		body, err := json.Marshal(spec.Scan)
		require.NoError(t, err)
		assert.NotContains(t, string(body), containedSecret, "and is given no value")
		assert.NotContains(t, string(body), base64.StdEncoding.EncodeToString([]byte(containedSecret)))
		before, err := redactor.TakeSnapshot(spec.Project)
		require.NoError(t, err)
		write(spec, spec.Project)
		rep := redactor.LeadScan(*spec.Scan, before)
		c.scan = &rep
		c.finish(0)
	}
}

func TestContainedRunFlagsASecretTheCallersScanFound(t *testing.T) {
	w, project := callerScanWorld(t)
	w.launcher.script = scanning(t, func(_ contained.Spec, project string) {
		_ = os.WriteFile(filepath.Join(project, "dump.txt"), []byte("key="+containedSecret), 0o600)
		_ = os.WriteFile(filepath.Join(project, "encoded.txt"), []byte(base64.StdEncoding.EncodeToString([]byte(containedSecret))), 0o600)
		_ = os.WriteFile(filepath.Join(project, "clean.txt"), []byte("nothing here"), 0o600)
	})
	res := w.runRaw(w.scanRequest(project), nil)
	assert.False(t, res.final.OK)
	assert.Equal(t, exitcode.PolicyDeny, res.final.ExitCode)
	assert.Contains(t, res.final.Error, "2 file(s)")
	assert.Contains(t, res.final.Error, "dump.txt")
	assert.NotContains(t, res.final.Error, "clean.txt")
	leaks := w.events(audit.ActionContainedLeakSuspected)
	require.Len(t, leaks, 1)
	assert.NotContains(t, fmt.Sprint(leaks[0]), containedSecret)
	assert.NotContains(t, res.stderr, "not scanned", "a scan that ran says nothing of the kind")
}

func TestContainedRunFlagsADecoyTheCallersScanFound(t *testing.T) {
	w, project := callerScanWorld(t)
	w.launcher.script = scanning(t, func(spec contained.Spec, project string) {
		for _, kv := range spec.Env {
			if name, value, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(name, "KEYLATCH_CANARY_") {
				_ = os.WriteFile(filepath.Join(project, "decoy.txt"), []byte(value), 0o600)
			}
		}
	})
	res := w.runRaw(w.scanRequest(project), nil)
	assert.False(t, res.final.OK)
	assert.Contains(t, res.final.Error, "decoy.txt")
}

func TestContainedRunSaysWhenTheCallersScanCouldNotLook(t *testing.T) {
	w, project := callerScanWorld(t)
	w.launcher.script = func(_ contained.Spec, c *fakeChild) {
		c.scan = &redactor.LeadReport{Unavailable: "open /p: permission denied"}
		c.finish(0)
	}
	res := w.runRaw(w.scanRequest(project), nil)
	assert.True(t, res.final.OK, "a project nothing could be read of is a warning, not a leak: %s", res.final.Error)
	assert.Contains(t, res.stderr, "not scanned for the credential")
	assert.Contains(t, res.stderr, "permission denied")
	exited := w.events(audit.ActionRunExited)
	require.Len(t, exited, 1)
	assert.Equal(t, "unavailable", exited[0].Extra["leak_scan"])
}

// A scan that did not cover what the run wrote is what a hostile child can cause
// by writing a great deal, so it is treated as the leak it may be hiding.
func TestContainedRunTreatsAnIncompleteScanAsALeak(t *testing.T) {
	for name, rep := range map[string]*redactor.LeadReport{
		"a scan that stopped":  {Incomplete: true},
		"no report":            nil,
		"too many files named": {Unscanned: make([]string, redactor.MaxUnscanned+1)},
		"too many hits":        {Hits: make([]redactor.LeadHit, 513)},
		"too long a candidate": {Hits: []redactor.LeadHit{{Path: "a", Data: make([]byte, 1<<20)}}},
	} {
		t.Run(name, func(t *testing.T) {
			w, project := callerScanWorld(t)
			w.launcher.script = func(_ contained.Spec, c *fakeChild) { c.scan = rep; c.finish(0) }
			res := w.runRaw(w.scanRequest(project), nil)
			assert.False(t, res.final.OK)
			assert.Equal(t, exitcode.PolicyDeny, res.final.ExitCode)
			assert.Contains(t, res.final.Error, "could not all be scanned for the credential")
			exited := w.events(audit.ActionRunExited)
			require.Len(t, exited, 1)
			assert.Equal(t, "incomplete", exited[0].Extra["leak_scan"])
			assert.Equal(t, "scan_incomplete", exited[0].Extra["reason"])
		})
	}
}

// What the scan held is confirmed before it is called short.
func TestContainedRunConfirmsWhatAnIncompleteScanHeld(t *testing.T) {
	w, project := callerScanWorld(t)
	w.launcher.script = func(spec contained.Spec, c *fakeChild) {
		before, _ := redactor.TakeSnapshot(spec.Project)
		_ = os.WriteFile(filepath.Join(spec.Project, "dump.txt"), []byte(containedSecret), 0o600)
		rep := redactor.LeadScan(*spec.Scan, before)
		rep.Incomplete = true
		c.scan = &rep
		c.finish(0)
	}
	res := w.runRaw(w.scanRequest(project), nil)
	assert.Contains(t, res.final.Error, "dump.txt", "the leak is reported, not only the shortfall")
	exited := w.events(audit.ActionRunExited)
	require.Len(t, exited, 1)
	assert.Equal(t, "incomplete", exited[0].Extra["leak_scan"])
}

// A report is the launcher's word, and the launcher is a process of the user: a
// candidate counts only where the plan says a value starts, so a report of
// guesses is no oracle for the broker's values.
func TestContainedRunConfirmsOnlyWhereTheValueStartsAndTheTagFits(t *testing.T) {
	for name, hit := range map[string]redactor.LeadHit{
		"the value inside the bytes, not at their start": {Path: "a.txt", Data: []byte("xx" + containedSecret)},
		"a guess":                     {Path: "a.txt", Data: []byte("guess-0123456789abcdefghijklmnop")},
		"the value after other bytes": {Path: "a.txt", Data: []byte("pre-" + containedSecret)},
	} {
		t.Run(name, func(t *testing.T) {
			w, project := callerScanWorld(t)
			w.launcher.script = func(_ contained.Spec, c *fakeChild) {
				c.scan = &redactor.LeadReport{Hits: []redactor.LeadHit{hit}}
				c.finish(0)
			}
			res := w.runRaw(w.scanRequest(project), nil)
			assert.True(t, res.final.OK, "nothing was confirmed: %s", res.final.Error)
		})
	}
}

// A run that makes part of the project unreadable cannot hide what it wrote
// there: the scan that could not look is a refused run, under the broker and
// without it.
func TestContainedRunRefusesWhenTheRunMadeTheProjectUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	lock := func(_ contained.Spec, project string) {
		locked := filepath.Join(project, "a-locked")
		_ = os.Mkdir(locked, 0o700)
		_ = os.Chmod(locked, 0)
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	}
	for name, callerPaths := range map[string]bool{"under the broker": true, "in the user's own daemon": false} {
		t.Run(name, func(t *testing.T) {
			w := newContainedWorld(t)
			w.srv.cfg.Contained.CallerPaths = callerPaths
			project := t.TempDir()
			w.launcher.script = func(spec contained.Spec, c *fakeChild) {
				var before *redactor.Snapshot
				if spec.Scan != nil {
					before, _ = redactor.TakeSnapshot(spec.Project)
				}
				lock(spec, spec.Project)
				if spec.Scan != nil {
					rep := redactor.LeadScan(*spec.Scan, before)
					c.scan = &rep
				}
				c.finish(0)
			}
			res := w.runRaw(w.scanRequest(project), nil)
			assert.False(t, res.final.OK)
			assert.Equal(t, exitcode.PolicyDeny, res.final.ExitCode)
			assert.Contains(t, res.final.Error, "could not all be scanned for the credential")
			exited := w.events(audit.ActionRunExited)
			require.Len(t, exited, 1)
			assert.Equal(t, "incomplete", exited[0].Extra["leak_scan"])
			assert.Equal(t, "scan_incomplete", exited[0].Extra["reason"])
		})
	}
}
