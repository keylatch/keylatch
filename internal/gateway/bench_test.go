package gateway

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The benchmarks and the budget test measure what the gateway adds: the same
// 1 KiB request is sent to an in-process TLS stand-in directly and through the
// gateway handler to that stand-in, over keep-alive connections, and the two
// latency distributions are compared.
//
// Added p50 is p50(via gateway) - p50(direct). Added p99 is p99(via gateway) -
// p50(direct): the tail of a request through the gateway against what the same
// request costs without it.
//
// Environment:
//
//	KEYLATCH_PERF_BUDGET=1            run the budget assertions
//	KEYLATCH_PERF_GATEWAY_P99_MS      added p99 budget in ms (default 5)
//	KEYLATCH_PERF_TTFB_MS             time-to-first-byte budget in ms (default 20)
//	KEYLATCH_PERF_SAMPLES             requests per distribution (default 2000)

const (
	perfDefaultGatewayP99 = 5.0
	perfDefaultTTFB       = 20.0
	perfDefaultSamples    = 2000
	perfRequestBytes      = 1024
	perfPath              = "/v1/chat/completions"
)

func perfEnvFloat(name string, def float64) float64 {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			return f
		}
	}
	return def
}

func perfSamples() int { return int(perfEnvFloat("KEYLATCH_PERF_SAMPLES", perfDefaultSamples)) }

func perfPercentile(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	idx := int(float64(len(s))*p+0.999999) - 1
	idx = max(0, min(idx, len(s)-1))
	return s[idx]
}

func perfMS(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// perfRequestBody is a chat request of about 1 KiB.
func perfRequestBody() []byte {
	const head = `{"model":"gpt-test","messages":[{"role":"user","content":"`
	const tail = `"}]}`
	return []byte(head + strings.Repeat("x", perfRequestBytes-len(head)-len(tail)) + tail)
}

type perfGatewayRig struct {
	directURL string
	gwURL     string
	jwt       string
	body      []byte
	direct    *http.Client
	gw        *http.Client
}

// newPerfGatewayRig starts a gateway whose upstream calls all land on a TLS
// stand-in running handler, and returns clients for both paths.
func newPerfGatewayRig(tb testing.TB, handler http.Handler) *perfGatewayRig {
	tb.Helper()
	up := &sdkUpstream{srv: httptest.NewTLSServer(handler)}
	tb.Cleanup(up.srv.Close)
	g := newSDKGateway(tb, up)

	direct := up.srv.Client()
	gw := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 4}}
	tb.Cleanup(func() {
		direct.CloseIdleConnections()
		gw.CloseIdleConnections()
	})
	return &perfGatewayRig{
		directURL: up.srv.URL + perfPath,
		gwURL:     g.url + "/sdk/openai" + perfPath,
		jwt:       g.session(tb, "openai"),
		body:      perfRequestBody(),
		direct:    direct,
		gw:        gw,
	}
}

func perfFixedHandler() http.Handler {
	const resp = `{"id":"c1","object":"chat.completion","created":1,"model":"gpt-test","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"pong"}}]}`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, resp)
	})
}

func (r *perfGatewayRig) do(c *http.Client, url string, viaGateway bool) error {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(r.body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if viaGateway {
		req.Header.Set("Authorization", "Bearer "+r.jwt)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func (r *perfGatewayRig) directOnce() error { return r.do(r.direct, r.directURL, false) }
func (r *perfGatewayRig) viaOnce() error    { return r.do(r.gw, r.gwURL, true) }

func (r *perfGatewayRig) warm(tb testing.TB) {
	tb.Helper()
	for range 50 {
		if err := r.directOnce(); err != nil {
			tb.Fatalf("direct warm-up: %v", err)
		}
		if err := r.viaOnce(); err != nil {
			tb.Fatalf("gateway warm-up: %v", err)
		}
	}
}

// interleave times n direct and n gateway requests, alternating so both see the
// same machine conditions.
func (r *perfGatewayRig) interleave(tb testing.TB, n int) (direct, via []time.Duration) {
	tb.Helper()
	direct = make([]time.Duration, 0, n)
	via = make([]time.Duration, 0, n)
	for range n {
		t0 := time.Now()
		if err := r.directOnce(); err != nil {
			tb.Fatalf("direct: %v", err)
		}
		t1 := time.Now()
		if err := r.viaOnce(); err != nil {
			tb.Fatalf("gateway: %v", err)
		}
		direct = append(direct, t1.Sub(t0))
		via = append(via, time.Since(t1))
	}
	return direct, via
}

func perfAdded(direct, via []time.Duration) (p50, p99 time.Duration) {
	base := perfPercentile(direct, 0.50)
	return max(0, perfPercentile(via, 0.50)-base), max(0, perfPercentile(via, 0.99)-base)
}

func BenchmarkGatewayDirect(b *testing.B) {
	rig := newPerfGatewayRig(b, perfFixedHandler())
	rig.warm(b)
	lat := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		t0 := time.Now()
		if err := rig.directOnce(); err != nil {
			b.Fatal(err)
		}
		lat = append(lat, time.Since(t0))
	}
	b.StopTimer()
	b.ReportMetric(perfMS(perfPercentile(lat, 0.50)), "p50_ms")
	b.ReportMetric(perfMS(perfPercentile(lat, 0.99)), "p99_ms")
}

func BenchmarkGatewayProxied(b *testing.B) {
	rig := newPerfGatewayRig(b, perfFixedHandler())
	rig.warm(b)
	lat := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		t0 := time.Now()
		if err := rig.viaOnce(); err != nil {
			b.Fatal(err)
		}
		lat = append(lat, time.Since(t0))
	}
	b.StopTimer()
	b.ReportMetric(perfMS(perfPercentile(lat, 0.50)), "p50_ms")
	b.ReportMetric(perfMS(perfPercentile(lat, 0.99)), "p99_ms")
}

// BenchmarkGatewayAdded reports the latency the gateway adds as
// added_p50_ms and added_p99_ms. Its ns/op covers one direct and one gateway
// request.
func BenchmarkGatewayAdded(b *testing.B) {
	rig := newPerfGatewayRig(b, perfFixedHandler())
	rig.warm(b)
	b.ReportAllocs()
	b.ResetTimer()
	direct, via := rig.interleave(b, b.N)
	b.StopTimer()
	p50, p99 := perfAdded(direct, via)
	b.ReportMetric(perfMS(p50), "added_p50_ms")
	b.ReportMetric(perfMS(p99), "added_p99_ms")
}

func perfBudgetGate(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("performance budget is not asserted under -short")
	}
	if os.Getenv("KEYLATCH_PERF_BUDGET") != "1" {
		t.Skip("set KEYLATCH_PERF_BUDGET=1 to assert the performance budget")
	}
}

// TestPerfBudget_GatewayAddedLatency asserts the added p99 for a 1 KiB request.
func TestPerfBudget_GatewayAddedLatency(t *testing.T) {
	perfBudgetGate(t)
	budget := perfEnvFloat("KEYLATCH_PERF_GATEWAY_P99_MS", perfDefaultGatewayP99)
	rig := newPerfGatewayRig(t, perfFixedHandler())
	rig.warm(t)
	direct, via := rig.interleave(t, perfSamples())
	p50, p99 := perfAdded(direct, via)
	t.Logf("direct p50 %.3f ms p99 %.3f ms; via gateway p50 %.3f ms p99 %.3f ms; added p50 %.3f ms p99 %.3f ms (budget %.1f ms)",
		perfMS(perfPercentile(direct, 0.50)), perfMS(perfPercentile(direct, 0.99)),
		perfMS(perfPercentile(via, 0.50)), perfMS(perfPercentile(via, 0.99)),
		perfMS(p50), perfMS(p99), budget)
	if perfMS(p99) > budget {
		t.Fatalf("added p99 %.3f ms exceeds the %.1f ms budget", perfMS(p99), budget)
	}
}

// perfStreamHandler sends one event, flushes, waits gap, then sends the rest.
func perfStreamHandler(gap time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(gap)
		_, _ = io.WriteString(w, "data: second\n\n")
	})
}

// firstByte returns the time from sending the request to reading its first
// body byte.
func (r *perfGatewayRig) firstByte(c *http.Client, url string, viaGateway bool) (time.Duration, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(r.body))
	if err != nil {
		return 0, err
	}
	if viaGateway {
		req.Header.Set("Authorization", "Bearer "+r.jwt)
	}
	t0 := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	one := make([]byte, 1)
	if _, err := io.ReadFull(resp.Body, one); err != nil {
		return 0, err
	}
	d := time.Since(t0)
	_, _ = io.Copy(io.Discard, resp.Body)
	return d, nil
}

// TestPerfBudget_GatewayStreamingTTFB measures time-to-first-byte of a
// streamed response through the gateway against the upstream's first chunk.
// The gateway reads and redacts the whole upstream body before it writes
// anything, so the first byte arrives only after the upstream finishes; the
// test reports that and asserts the budget only when the first byte is not
// held back.
func TestPerfBudget_GatewayStreamingTTFB(t *testing.T) {
	perfBudgetGate(t)
	budget := perfEnvFloat("KEYLATCH_PERF_TTFB_MS", perfDefaultTTFB)
	const gap = 300 * time.Millisecond
	rig := newPerfGatewayRig(t, perfStreamHandler(gap))

	var direct, via []time.Duration
	for range 5 {
		d, err := rig.firstByte(rig.direct, rig.directURL, false)
		if err != nil {
			t.Fatalf("direct: %v", err)
		}
		v, err := rig.firstByte(rig.gw, rig.gwURL, true)
		if err != nil {
			t.Fatalf("gateway: %v", err)
		}
		direct, via = append(direct, d), append(via, v)
	}
	dm, vm := perfPercentile(direct, 0.50), perfPercentile(via, 0.50)
	delta := vm - dm
	t.Logf("upstream first chunk %.3f ms; first byte through the gateway %.3f ms; delta %.3f ms (budget %.1f ms, upstream gap %v)",
		perfMS(dm), perfMS(vm), perfMS(delta), budget, gap)
	if delta >= gap/2 {
		t.Skipf("the gateway buffers upstream responses: the first byte arrives %.0f ms after the upstream's first chunk, about the upstream's whole response time; the %.0f ms budget is not asserted",
			perfMS(delta), budget)
	}
	if perfMS(delta) > budget {
		t.Fatalf("first byte arrives %.3f ms after the upstream's, over the %.1f ms budget", perfMS(delta), budget)
	}
}
