//go:build soak

// Package soak runs the gateway in-process under steady load for a long
// time and fails on request errors or on heap and goroutine growth.
//
// Environment:
//
//	KEYLATCH_SOAK_DURATION            run length (default 2h)
//	KEYLATCH_SOAK_RENEW_INTERVAL      session token renewal period (default 10m)
//	KEYLATCH_SOAK_REQUEST_INTERVAL    time between requests (default 1s)
//	KEYLATCH_SOAK_HEAP_GROWTH_PCT     tolerated heap growth in percent (default 20)
//	KEYLATCH_SOAK_HEAP_SLACK_KIB      heap growth below this many KiB is ignored (default 1024)
//	KEYLATCH_SOAK_GOROUTINE_SLACK     goroutines allowed above the baseline (default 5)
package soak

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/ui"
)

func TestMain(m *testing.M) {
	if err := registry.InitFromConfig(context.Background(), os.Getenv); err != nil {
		fmt.Fprintf(os.Stderr, "soak TestMain: InitFromConfig: %v\n", err)
		os.Exit(1)
	}
	enforce.SetDefault(enforce.AllowAll())
	os.Exit(m.Run())
}

func envDuration(t *testing.T, name string, def time.Duration) time.Duration {
	t.Helper()
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		t.Fatalf("%s=%q is not a positive duration", name, v)
	}
	return d
}

func envFloat(t *testing.T, name string, def float64) float64 {
	t.Helper()
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 {
		t.Fatalf("%s=%q is not a non-negative number", name, v)
	}
	return f
}

type mapVault map[string][]byte

func (v mapVault) Get(_ context.Context, path string) ([]byte, backend.Meta, error) {
	val, ok := v[path]
	if !ok {
		return nil, backend.Meta{}, backend.ErrNotFound
	}
	return append([]byte(nil), val...), backend.Meta{}, nil
}

// answerPublicDNS makes name lookups in this process resolve every name to one
// public address, so the gateway's SSRF check passes without a network. The
// upstream connection itself is redirected to the stand-in by the HTTP client.
func answerPublicDNS(t *testing.T) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dns listen: %v", err)
	}
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if reply, ok := dnsReply(buf[:n]); ok {
				_, _ = pc.WriteTo(reply, from)
			}
		}
	}()
	prev := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
		},
	}
	t.Cleanup(func() {
		net.DefaultResolver = prev
		_ = pc.Close()
	})
}

func dnsReply(query []byte) ([]byte, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil, false
	}
	q, err := p.Question()
	if err != nil {
		return nil, false
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionAvailable: true})
	if b.StartQuestions() != nil || b.Question(q) != nil || b.StartAnswers() != nil {
		return nil, false
	}
	if q.Type == dnsmessage.TypeA {
		err = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}})
		if err != nil {
			return nil, false
		}
	}
	out, err := b.Finish()
	return out, err == nil
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

func readSample(at time.Duration) sample {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return sample{at: at, heap: float64(ms.HeapInuse), goroutines: float64(runtime.NumGoroutine())}
}

func TestSoak(t *testing.T) {
	duration := envDuration(t, "KEYLATCH_SOAK_DURATION", 2*time.Hour)
	renewEvery := envDuration(t, "KEYLATCH_SOAK_RENEW_INTERVAL", 10*time.Minute)
	reqEvery := envDuration(t, "KEYLATCH_SOAK_REQUEST_INTERVAL", time.Second)
	sampleEvery := min(max(duration/200, time.Second), 30*time.Second)
	lim := limits{
		warmup:         min(duration/10, 10*time.Minute),
		heapGrowthPct:  envFloat(t, "KEYLATCH_SOAK_HEAP_GROWTH_PCT", 20),
		heapSlackBytes: envFloat(t, "KEYLATCH_SOAK_HEAP_SLACK_KIB", 1024) * 1024,
		goroutineSlack: envFloat(t, "KEYLATCH_SOAK_GOROUTINE_SLACK", 5),
	}

	answerPublicDNS(t)

	var upstreamHits atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"c1","object":"chat.completion","created":1,"model":"gpt-test","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"pong"}}]}`)
	}))
	t.Cleanup(upstream.Close)
	toUpstream := upstream.Client().Transport.(*http.Transport).Clone()
	toUpstream.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the stand-in upstream has a self-signed certificate
	toUpstream.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
	}

	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	salt, dek := make([]byte, 32), make([]byte, 32)
	for i := range salt {
		salt[i], dek[i] = byte(i+1), byte(i+7)
	}
	auditDir := filepath.Join(dir, "audit")
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		t.Fatal(err)
	}
	al, err := audit.Open(filepath.Join(auditDir, "audit.log"), salt, dek)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = al.Close() })

	storePath := filepath.Join(dir, "tokens.json")
	addr := freeAddr(t)
	srv, err := gateway.New(gateway.ServerOptions{
		Bind:               addr,
		SigningKey:         key,
		TokenStorePath:     storePath,
		ApprovalsDir:       filepath.Join(dir, "approvals"),
		Env:                func(string) string { return "" },
		Vault:              mapVault{"default/ai/openai/api_key": []byte("cred-" + strings.Repeat("z", 24))},
		OverrideHTTPClient: &http.Client{Transport: toUpstream},
		AuditLogger:        al,
		Metrics:            &ui.MetricsCollector{},
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	ctx, stop := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		stop()
		<-served
	})

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 2}}
	t.Cleanup(client.CloseIdleConnections)
	base := "http://" + addr
	waitHealthy(t, client, base+"/health")

	var caps []string
	seen := map[string]bool{}
	for _, rt := range srv.Routes() {
		if rt.Provider == "openai" && !seen[rt.Capability] {
			seen[rt.Capability] = true
			caps = append(caps, rt.Capability)
		}
	}
	mint := func() (string, string) {
		jwtStr, tok, err := token.Mint(token.TokenSpec{
			Actor:        "soak",
			Capabilities: caps,
			TTL:          time.Hour,
			SigningKey:   key,
			StorePath:    storePath,
		})
		if err != nil {
			t.Fatalf("mint: %v", err)
		}
		return jwtStr, tok.ID
	}
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"` + strings.Repeat("x", 900) + `"}]}`)
	post := func(jwtStr string) (int, error) {
		req, err := http.NewRequest(http.MethodPost, base+"/sdk/openai/v1/chat/completions", bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+jwtStr)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		_, err = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, err
	}

	jwtStr, tokenID := mint()
	var requests, failures, renewals int
	fail := func(format string, args ...any) {
		failures++
		t.Errorf(format, args...)
	}
	request := func() {
		requests++
		status, err := post(jwtStr)
		switch {
		case err != nil:
			fail("request %d: %v", requests, err)
		case status != http.StatusOK:
			fail("request %d: status %d", requests, status)
		}
	}

	// One request first, so the keep-alive connection and the lazily started
	// parts of the server exist before the baseline is read.
	request()
	time.Sleep(200 * time.Millisecond)
	lim.baseGoroutines = readSample(0).goroutines
	t.Logf("soak: %v at one request per %v, renewing every %v, sampling every %v, warm-up %v; baseline %.0f goroutines",
		duration, reqEvery, renewEvery, sampleEvery, lim.warmup, lim.baseGoroutines)

	start := time.Now()
	deadline := time.NewTimer(duration)
	defer deadline.Stop()
	reqTick := time.NewTicker(reqEvery)
	defer reqTick.Stop()
	renewTick := time.NewTicker(renewEvery)
	defer renewTick.Stop()
	sampleTick := time.NewTicker(sampleEvery)
	defer sampleTick.Stop()

	var samples []sample
loop:
	for {
		select {
		case <-deadline.C:
			break loop
		case <-reqTick.C:
			request()
		case <-renewTick.C:
			oldJWT, oldID := jwtStr, tokenID
			jwtStr, tokenID = mint()
			if err := token.Revoke(oldID, storePath, key); err != nil {
				fail("revoke the replaced token: %v", err)
			}
			if status, err := post(oldJWT); err == nil && status == http.StatusOK {
				fail("the replaced token is still accepted after renewal %d", renewals+1)
			}
			renewals++
			request()
		case <-sampleTick.C:
			s := readSample(time.Since(start))
			samples = append(samples, s)
			t.Logf("t=%v heap %.2f MiB goroutines %.0f requests %d failures %d renewals %d",
				s.at.Round(time.Second), s.heap/(1<<20), s.goroutines, requests, failures, renewals)
		}
	}

	if got, want := upstreamHits.Load(), int64(requests-failures); got < want {
		t.Errorf("the upstream saw %d requests, fewer than the %d that succeeded", got, want)
	}
	for _, p := range analyze(samples, lim) {
		t.Error(p)
	}
	t.Logf("soak done: %d requests, %d failures, %d renewals, %d samples", requests, failures, renewals, len(samples))
}

func waitHealthy(t *testing.T, c *http.Client, url string) {
	t.Helper()
	for range 100 {
		resp, err := c.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the gateway did not become healthy at %s", url)
}
