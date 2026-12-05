//go:build !windows

package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/adapter"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/runner"
)

func TestRunTableDoesNotSweepARenewedRun(t *testing.T) {
	var tab runTable
	renewed := &runState{id: "renewed", started: time.Now().Add(-3 * sessionTTL)}
	renewed.touch()
	silent := &runState{id: "silent", started: time.Now().Add(-3 * sessionTTL)}
	assert.Empty(t, tab.add(renewed))
	assert.Empty(t, tab.add(silent), "the silent run is swept by the next add, not its own")

	expired := tab.add(&runState{id: "fresh", started: time.Now()})
	require.Len(t, expired, 1)
	assert.Equal(t, "silent", expired[0].id)
	assert.NotNil(t, tab.get("renewed"))
}

func TestRunLastSeenFollowsTheLatestRenewal(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	r := &runState{started: started}
	assert.Equal(t, started, r.lastSeen())
	r.touch()
	assert.WithinDuration(t, time.Now(), r.lastSeen(), time.Second)
}

func renewRequest(t *testing.T, w *containedWorld, req Request) Response {
	t.Helper()
	req.Op = OpRenewSession
	conn := w.connect(context.Background())
	require.NoError(t, writeFrame(conn, req))
	var resp Response
	require.NoError(t, readFrame(bufio.NewReader(conn), &resp, maxFrame))
	return resp
}

func leasedAdapterWorld(t *testing.T, lease time.Duration) *containedWorld {
	t.Helper()
	w := newContainedWorld(t)
	mgr, err := adapter.NewManager(adapter.Config{
		Resolver: fixedResolver{"db_password": dbPassword}, Audit: w.audit, PlainUpstream: true,
		Upstream: placeholder.Upstream{Dial: trustDB(make(chan string, 2))}, Lease: lease,
	})
	require.NoError(t, err)
	t.Cleanup(mgr.Close)
	w.srv.cfg.Adapters = mgr
	return w
}

func TestRenewSessionOp(t *testing.T) {
	w := leasedAdapterWorld(t, 5*time.Minute)
	resp := session(t, w, adapterRequest())
	require.True(t, resp.OK, resp.Error)
	assert.Equal(t, 300, resp.Session.LeaseSeconds)
	id, runID := resp.Session.ProxyID, resp.Session.RunID

	run := w.srv.runs.get(runID)
	require.NotNil(t, run)
	assert.Zero(t, run.seen.Load())

	key := resp.Session.LeaseKey
	require.NotEmpty(t, key)

	got := renewRequest(t, w, Request{Proxy: id, RunID: runID, LeaseKey: key})
	require.True(t, got.OK, got.Error)
	assert.NotZero(t, run.seen.Load(), "a renewal marks the run alive")

	got = renewRequest(t, w, Request{Proxy: "no-such-session", RunID: runID, LeaseKey: key})
	assert.False(t, got.OK)
	assert.Equal(t, CodeNotFound, got.Code)
	assert.Equal(t, exitcode.Missing, got.ExitCode)

	sess, ok := w.srv.cfg.Adapters.Get(id)
	require.True(t, ok)
	sess.Close("test")
	got = renewRequest(t, w, Request{Proxy: id, RunID: runID, LeaseKey: key})
	assert.Equal(t, CodeNotFound, got.Code, "an ended session is not revived")
}

func TestRenewSessionNeedsTheLeaseKey(t *testing.T) {
	w := leasedAdapterWorld(t, 5*time.Minute)
	resp := session(t, w, adapterRequest())
	require.True(t, resp.OK, resp.Error)
	id, runID, key := resp.Session.ProxyID, resp.Session.RunID, resp.Session.LeaseKey
	run := w.srv.runs.get(runID)
	require.NotNil(t, run)

	for name, req := range map[string]Request{
		"no key":     {Proxy: id, RunID: runID},
		"wrong key":  {Proxy: id, RunID: runID, LeaseKey: strings.Repeat("0", len(key))},
		"id as key":  {Proxy: id, RunID: runID, LeaseKey: id},
		"short key":  {Proxy: id, RunID: runID, LeaseKey: key[:len(key)-1]},
		"longer key": {Proxy: id, RunID: runID, LeaseKey: key + "0"},
	} {
		got := renewRequest(t, w, req)
		assert.False(t, got.OK, name)
		assert.Equal(t, CodeNotFound, got.Code, name)
		assert.Equal(t, "no such live session", got.Error, name+": a wrong key looks like a missing session")
	}
	assert.Zero(t, run.seen.Load(), "a refused renewal does not mark the run alive")

	for _, env := range resp.Session.Env.Set {
		assert.NotContains(t, env.Value, key, "the child environment never holds the lease key: %s", env.Name)
	}
	assert.True(t, renewRequest(t, w, Request{Proxy: id, RunID: runID, LeaseKey: key}).OK)
}

func TestRenewSessionOpIsGatedLikeTheProxy(t *testing.T) {
	assert.True(t, gated(Request{Op: OpRenewSession}))
	assert.Equal(t, gated(Request{Op: OpProxy}), gated(Request{Op: OpRenewSession}))
	assert.False(t, gated(Request{Op: OpEndSession}), "ending a session stays open")
}

func TestRenewSessionRefusedWhenTheGateRefuses(t *testing.T) {
	w := leasedAdapterWorld(t, 5*time.Minute)
	resp := session(t, w, adapterRequest())
	require.True(t, resp.OK, resp.Error)
	req := Request{Proxy: resp.Session.ProxyID, RunID: resp.Session.RunID, LeaseKey: resp.Session.LeaseKey}
	require.True(t, renewRequest(t, w, req).OK)

	w.srv.cfg.Gate = func(context.Context, callerkind.Result) error { return errors.New("policy is revoked") }
	got := renewRequest(t, w, req)
	assert.False(t, got.OK)
	assert.Equal(t, CodeRefused, got.Code, "a broken policy lets the lease lapse")
}

func TestLeaseSecondsRoundsUp(t *testing.T) {
	assert.Equal(t, 0, leaseSeconds(0))
	assert.Equal(t, 1, leaseSeconds(time.Millisecond))
	assert.Equal(t, 1, leaseSeconds(time.Second))
	assert.Equal(t, 2, leaseSeconds(1001*time.Millisecond))
	assert.Equal(t, 300, leaseSeconds(5*time.Minute))
}

func TestFixedSessionReportsNoLease(t *testing.T) {
	w := leasedAdapterWorld(t, 0)
	resp := session(t, w, adapterRequest())
	require.True(t, resp.OK, resp.Error)
	assert.Zero(t, resp.Session.LeaseSeconds)
}

func TestClientRenewSession(t *testing.T) {
	w := leasedAdapterWorld(t, time.Minute)
	resp := session(t, w, adapterRequest())
	require.True(t, resp.OK, resp.Error)

	sock := serveWorld(t, w)
	c, err := NewClient(lookupOf(map[string]string{"KEYLATCH_SOCKET": sock}))
	require.NoError(t, err)
	c.SetRun(resp.Session.RunID)
	key := resp.Session.LeaseKey
	require.NoError(t, c.RenewSession(resp.Session.ProxyID, key))
	assert.ErrorIs(t, c.RenewSession("no-such-session", key), ErrSessionEnded)
	assert.ErrorIs(t, c.RenewSession(resp.Session.ProxyID, "wrong"), ErrSessionEnded, "the session id alone cannot renew")
	require.NoError(t, c.EndSession(resp.Session.ProxyID))
	assert.ErrorIs(t, c.RenewSession(resp.Session.ProxyID, key), ErrSessionEnded)
}

// serveWorld listens for the world's server on a socket and returns its path.
func serveWorld(t *testing.T, w *containedWorld) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s", "k.sock")
	ln, err := Listen(sock)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = w.srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return sock
}

func TestKeepLeasedRenewsUntilStopped(t *testing.T) {
	var calls atomic.Int32
	ticked := make(chan struct{}, 64)
	stop := keepLeased(func(context.Context) error {
		calls.Add(1)
		select {
		case ticked <- struct{}{}:
		default:
		}
		return nil
	}, 30*time.Millisecond, nil)
	for range 3 {
		select {
		case <-ticked:
		case <-time.After(5 * time.Second):
			t.Fatal("the session was not renewed")
		}
	}
	stop()
	after := calls.Load()
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, after, calls.Load(), "no renewal after stop")
	stop() // stopping twice is harmless
}

func TestKeepLeasedSurvivesTransientErrors(t *testing.T) {
	var calls atomic.Int32
	var lost atomic.Bool
	ticked := make(chan struct{}, 64)
	stop := keepLeased(func(context.Context) error {
		n := calls.Add(1)
		select {
		case ticked <- struct{}{}:
		default:
		}
		if n <= 2 {
			return errors.New("daemon restarting")
		}
		return nil
	}, 30*time.Millisecond, func() { lost.Store(true) })
	defer stop()
	for range 4 {
		select {
		case <-ticked:
		case <-time.After(5 * time.Second):
			t.Fatal("renewal stopped after a transient error")
		}
	}
	assert.False(t, lost.Load())
}

func TestKeepLeasedReportsALostSessionOnceAndStops(t *testing.T) {
	var calls atomic.Int32
	lost := make(chan struct{}, 4)
	stop := keepLeased(func(context.Context) error { calls.Add(1); return fmt.Errorf("renew: %w", ErrSessionEnded) }, 30*time.Millisecond, func() { lost <- struct{}{} })
	defer stop()
	select {
	case <-lost:
	case <-time.After(5 * time.Second):
		t.Fatal("the lost session was not reported")
	}
	time.Sleep(150 * time.Millisecond)
	assert.EqualValues(t, 1, calls.Load(), "no renewal after the session is gone")
	assert.Len(t, lost, 0)
}

func TestKeepLeasedGivesEachRenewalADeadline(t *testing.T) {
	var calls atomic.Int32
	reached := make(chan error, 8)
	stop := keepLeased(func(ctx context.Context) error {
		calls.Add(1)
		<-ctx.Done() // a daemon that never answers
		reached <- ctx.Err()
		return ctx.Err()
	}, 3*time.Second, nil)
	defer stop()
	select {
	case err := <-reached:
		assert.ErrorIs(t, err, context.DeadlineExceeded, "the hung renewal was cut off by its own deadline")
	case <-time.After(5 * time.Second):
		t.Fatal("a hung renewal was never cut off")
	}
}

func TestKeepLeasedStopDuringARenewalStaysQuiet(t *testing.T) {
	inFlight := make(chan struct{})
	release := make(chan struct{})
	var lost atomic.Bool
	stop := keepLeased(func(context.Context) error {
		close(inFlight)
		<-release
		return ErrSessionEnded
	}, 30*time.Millisecond, func() { lost.Store(true) })
	<-inFlight
	go func() { time.Sleep(20 * time.Millisecond); close(release) }()
	stop()
	time.Sleep(100 * time.Millisecond)
	assert.False(t, lost.Load(), "a renewal that ends after stop does not report the session as ended")
}

func TestKeepLeasedWithoutALeaseDoesNothing(t *testing.T) {
	stop := keepLeased(func(context.Context) error { t.Error("renewed without a lease"); return nil }, 0, nil)
	time.Sleep(20 * time.Millisecond)
	stop()
}

func TestStartCredentialEndpointGCP(t *testing.T) {
	env, cleanup, err := startCredentialEndpoint(context.Background(), &CredentialEndpoint{
		Protocol: EndpointGCEMetadata, Field: "access_token", Token: "klph_placeholder-token",
		Account: "app@project.iam.gserviceaccount.com", Scopes: []string{"scope-a"},
	})
	require.NoError(t, err)
	vars := map[string]string{}
	for _, e := range env {
		vars[e.Name] = e.Value
	}
	host := vars["GCE_METADATA_HOST"]
	assert.True(t, strings.HasPrefix(host, "127.0.0.1:"), host)
	assert.Contains(t, host, "/klph_", "the host carries the path token")
	assert.Equal(t, strings.SplitN(host, "/", 2)[0], vars["GCE_METADATA_IP"])
	assert.NotContains(t, host, "placeholder-token")

	file := vars["CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"]
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.Equal(t, "klph_placeholder-token", string(data))
	if runtime.GOOS != "windows" {
		info, err := os.Stat(file)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	req, err := http.NewRequest("GET", "http://"+host+"/computeMetadata/v1/instance/service-accounts/default/token?scopes=scope-a", nil)
	require.NoError(t, err)
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, 200, resp.StatusCode)
	assert.Contains(t, string(body), "klph_placeholder-token")

	cfg := vars["CLOUDSDK_CONFIG"]
	require.NotEmpty(t, cfg, "gcloud and Google ADC are pointed away from the user's own configuration")
	entries, err := os.ReadDir(cfg)
	require.NoError(t, err)
	assert.Empty(t, entries, "the configuration directory is empty")
	assert.Equal(t, filepath.Dir(file), filepath.Dir(cfg), "it lives in the run's directory")

	cleanup()
	_, err = os.Stat(cfg)
	assert.True(t, os.IsNotExist(err), "the configuration directory goes with the run")
	_, err = os.Stat(file)
	assert.True(t, os.IsNotExist(err), "the token file is removed")
	_, err = os.Stat(filepath.Dir(file))
	assert.True(t, os.IsNotExist(err), "so is its directory")
	conn, err := net.DialTimeout("tcp", vars["GCE_METADATA_IP"], time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	assert.Error(t, err, "the endpoint is closed")
}

func TestStartCredentialEndpointAzure(t *testing.T) {
	env, cleanup, err := startCredentialEndpoint(context.Background(), &CredentialEndpoint{
		Protocol: EndpointAppServiceIdentity, Field: "access_token", Token: "klph_placeholder-token", Resource: "https://management.azure.com/",
	})
	require.NoError(t, err)
	vars := map[string]string{}
	for _, e := range env {
		vars[e.Name] = e.Value
	}
	require.Len(t, vars, 3)
	cfg := vars["AZURE_CONFIG_DIR"]
	require.NotEmpty(t, cfg, "the Azure CLI is pointed away from the user's own sign-in")
	entries, err := os.ReadDir(cfg)
	require.NoError(t, err)
	assert.Empty(t, entries)
	defer func() {
		cleanup()
		_, err := os.Stat(cfg)
		assert.True(t, os.IsNotExist(err), "the directory goes with the run")
	}()
	assert.True(t, strings.HasPrefix(vars["IDENTITY_ENDPOINT"], "http://127.0.0.1:"))
	assert.NotEmpty(t, vars["IDENTITY_HEADER"])
	assert.NotContains(t, vars["IDENTITY_ENDPOINT"]+vars["IDENTITY_HEADER"], "placeholder-token")
}

func TestStartCredentialEndpointRefusesWhatItDoesNotServe(t *testing.T) {
	_, _, err := startCredentialEndpoint(context.Background(), &CredentialEndpoint{Protocol: "ec2_imds", Token: "klph_x"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ec2_imds")

	_, _, err = startCredentialEndpoint(context.Background(), &CredentialEndpoint{Protocol: EndpointGCEMetadata, Token: "klph_x"})
	assert.Error(t, err, "a GCP endpoint needs an account and scopes")
}

// runDaemon answers the run session ops of one run and records the ops it saw.
type runDaemon struct {
	mu      sync.Mutex
	ops     []Op
	session Session
	sock    string
}

func startRunDaemon(t *testing.T, sess Session) *runDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	d := &runDaemon{session: sess, sock: filepath.Join(dir, "s", "k.sock")}
	ln, err := Listen(d.sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(conn)
		}
	}()
	return d
}

func (d *runDaemon) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	var req Request
	if err := readFrame(bufio.NewReader(conn), &req, maxFrame); err != nil {
		return
	}
	d.mu.Lock()
	d.ops = append(d.ops, req.Op)
	sess := d.session
	d.mu.Unlock()
	switch req.Op {
	case OpRunSession:
		_ = writeFrame(conn, Response{OK: true, Session: &sess})
	default:
		_ = writeFrame(conn, Response{OK: true})
	}
}

func (d *runDaemon) seen() []Op {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]Op(nil), d.ops...)
}

// TestEndpointChild is the process `run` starts below: it reads a token
// through the credential endpoint the way a Google client library would.
func TestEndpointChild(t *testing.T) {
	if os.Getenv("HELPER_ENDPOINT_CHILD") != "1" {
		return
	}
	host := os.Getenv("GCE_METADATA_HOST")
	req, _ := http.NewRequest("GET", "http://"+host+"/computeMetadata/v1/instance/service-accounts/default/token?scopes=scope-a", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		fmt.Printf("request: %v\n", err)
		os.Exit(3)
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	file := os.Getenv("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE")
	fromFile, _ := os.ReadFile(file)
	fmt.Printf("token=%s\nfile=%s\nfilecontent=%s\nip=%s\nhost=%s\n", body.AccessToken, file, fromFile, os.Getenv("GCE_METADATA_IP"), host)
	time.Sleep(time.Duration(len(os.Getenv("HELPER_SLEEP"))) * 100 * time.Millisecond)
	os.Exit(0)
}

func childFields(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			m[k] = v
		}
	}
	return m
}

func TestRunServesTheCredentialEndpointAndRenewsTheSession(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the placeholder runtime is Linux-only")
	}
	d := startRunDaemon(t, Session{
		Runtime: "placeholder", ProxyID: "proxy-1", RunID: "run-1", CAPEM: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
		LeaseSeconds: 1, Env: runner.SessionEnv{},
		CredentialEndpoint: &CredentialEndpoint{
			Protocol: EndpointGCEMetadata, Field: "access_token", Token: "klph_run-placeholder",
			Account: "app@project.iam.gserviceaccount.com", Scopes: []string{"scope-a"},
		},
	})
	t.Setenv("HELPER_ENDPOINT_CHILD", "1")
	t.Setenv("HELPER_SLEEP", strings.Repeat("x", 14)) // 1.4 s: several third-of-a-lease ticks
	t.Setenv("GCE_METADATA_HOST", "inherited.invalid")
	t.Setenv("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", "/inherited/file")

	var out, errOut strings.Builder
	code, handled := Handle(context.Background(), lookupOf(map[string]string{"KEYLATCH_SOCKET": d.sock}),
		[]string{"run", "--runtime", "placeholder", "gcp", "--", os.Args[0], "-test.run=^TestEndpointChild$"}, IO{Out: &out, ErrOut: &errOut})
	require.True(t, handled)
	require.Zero(t, code, "stdout=%q stderr=%q", out.String(), errOut.String())

	got := childFields(out.String())
	assert.Equal(t, "klph_run-placeholder", got["token"], "the child reads the placeholder through the endpoint")
	assert.Equal(t, "klph_run-placeholder", got["filecontent"])
	assert.NotEqual(t, "inherited.invalid", got["host"], "the endpoint wins over the inherited value")
	assert.True(t, strings.HasPrefix(got["ip"], "127.0.0.1:"))
	_, err := os.Stat(got["file"])
	assert.True(t, os.IsNotExist(err), "the token file goes away with the child")
	conn, err := net.DialTimeout("tcp", got["ip"], time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	assert.Error(t, err, "the endpoint goes away with the child")

	ops := d.seen()
	require.Equal(t, OpRunSession, ops[0])
	renewals, end, lastRenew := 0, -1, -1
	for i, op := range ops {
		switch op {
		case OpRenewSession:
			renewals++
			lastRenew = i
		case OpEndSession:
			end = i
		}
	}
	assert.GreaterOrEqual(t, renewals, 1, "ops = %v", ops)
	require.GreaterOrEqual(t, end, 0, "ops = %v", ops)
	assert.Less(t, lastRenew, end, "renewal stops before the session is ended: %v", ops)
	assert.Equal(t, OpRunExit, ops[len(ops)-1])
}

func TestRunRefusesAnEndpointItCannotServe(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the placeholder runtime is Linux-only")
	}
	d := startRunDaemon(t, Session{
		Runtime: "placeholder", ProxyID: "proxy-1", RunID: "run-1", CAPEM: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
		CredentialEndpoint: &CredentialEndpoint{Protocol: "ec2_imds", Token: "klph_x"},
	})
	t.Setenv("HELPER_ENDPOINT_CHILD", "1")
	var out, errOut strings.Builder
	code, handled := Handle(context.Background(), lookupOf(map[string]string{"KEYLATCH_SOCKET": d.sock}),
		[]string{"run", "--runtime", "placeholder", "gcp", "--", os.Args[0], "-test.run=^TestEndpointChild$"}, IO{Out: &out, ErrOut: &errOut})
	require.True(t, handled)
	assert.Equal(t, exitcode.OperationFailed, code)
	assert.Contains(t, errOut.String(), "ec2_imds")
	assert.Empty(t, out.String(), "the child never ran")
	assert.Contains(t, d.seen(), OpEndSession, "the session is still ended")
}
