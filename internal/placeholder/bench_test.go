package placeholder

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The benchmarks and the budget test measure what a placeholder tunnel adds:
// the same 1 KiB request goes to an in-process TLS stand-in directly (carrying
// the real credential) and through an established tunnel session (carrying the
// placeholder), over keep-alive connections, and the two latency distributions
// are compared.
//
// Added p50 is p50(through the tunnel) - p50(direct). Added p99 is
// p99(through the tunnel) - p50(direct).
//
// Environment:
//
//	KEYLATCH_PERF_BUDGET=1            run the budget assertions
//	KEYLATCH_PERF_PLACEHOLDER_P99_MS  added p99 budget in ms (default 10)
//	KEYLATCH_PERF_TTFB_MS             time-to-first-byte budget in ms (default 20)
//	KEYLATCH_PERF_SAMPLES             requests per distribution (default 2000)

const (
	perfDefaultPlaceholderP99 = 10.0
	perfDefaultTTFB           = 20.0
	perfDefaultSamples        = 2000
	perfRequestBytes          = 1024
	perfURL                   = "https://api.stripe.com/v1/charges"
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

type perfRig struct {
	h      *harness
	body   []byte
	direct *http.Client
	tunnel *http.Client
}

// newPerfRig opens a tunnel session in front of a TLS stand-in running handler
// and returns a client that bypasses the tunnel and one that goes through it.
func newPerfRig(tb testing.TB, handler http.Handler) *perfRig {
	tb.Helper()
	h := newHarness(tb, func(c *Config, _ *OpenRequest) { c.MaxUses = 1 << 30 })
	h.up.srv.Config.Handler = handler

	body := []byte(`{"amount":100,"note":"` + strings.Repeat("x", perfRequestBytes-len(`{"amount":100,"note":""}`)) + `"}`)
	direct := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: h.up.pool, ServerName: "api.stripe.com"},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, h.up.srv.Listener.Addr().String())
		},
		MaxIdleConnsPerHost: 4,
	}}
	tunnel := h.client(false)
	tb.Cleanup(direct.CloseIdleConnections)
	return &perfRig{h: h, body: body, direct: direct, tunnel: tunnel}
}

func perfFixedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"ch_1","object":"charge","paid":true}`)
	})
}

func (r *perfRig) do(c *http.Client, secret string) error {
	req, err := http.NewRequest(http.MethodPost, perfURL, bytes.NewReader(r.body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+secret)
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

func (r *perfRig) directOnce() error { return r.do(r.direct, realSecret) }
func (r *perfRig) tunnelOnce() error { return r.do(r.tunnel, r.h.placeholder()) }

func (r *perfRig) warm(tb testing.TB) {
	tb.Helper()
	for range 50 {
		if err := r.directOnce(); err != nil {
			tb.Fatalf("direct warm-up: %v", err)
		}
		if err := r.tunnelOnce(); err != nil {
			tb.Fatalf("tunnel warm-up: %v", err)
		}
	}
}

func (r *perfRig) interleave(tb testing.TB, n int) (direct, via []time.Duration) {
	tb.Helper()
	direct = make([]time.Duration, 0, n)
	via = make([]time.Duration, 0, n)
	for range n {
		t0 := time.Now()
		if err := r.directOnce(); err != nil {
			tb.Fatalf("direct: %v", err)
		}
		t1 := time.Now()
		if err := r.tunnelOnce(); err != nil {
			tb.Fatalf("tunnel: %v", err)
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

func BenchmarkPlaceholderDirect(b *testing.B) {
	rig := newPerfRig(b, perfFixedHandler())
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

func BenchmarkPlaceholderTunnel(b *testing.B) {
	rig := newPerfRig(b, perfFixedHandler())
	rig.warm(b)
	lat := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		t0 := time.Now()
		if err := rig.tunnelOnce(); err != nil {
			b.Fatal(err)
		}
		lat = append(lat, time.Since(t0))
	}
	b.StopTimer()
	b.ReportMetric(perfMS(perfPercentile(lat, 0.50)), "p50_ms")
	b.ReportMetric(perfMS(perfPercentile(lat, 0.99)), "p99_ms")
}

// BenchmarkPlaceholderAdded reports the latency the tunnel adds as
// added_p50_ms and added_p99_ms. Its ns/op covers one direct and one tunnel
// request.
func BenchmarkPlaceholderAdded(b *testing.B) {
	rig := newPerfRig(b, perfFixedHandler())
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

// TestPerfBudget_PlaceholderAddedLatency asserts the added p99 for a 1 KiB
// request inside an established tunnel.
func TestPerfBudget_PlaceholderAddedLatency(t *testing.T) {
	perfBudgetGate(t)
	budget := perfEnvFloat("KEYLATCH_PERF_PLACEHOLDER_P99_MS", perfDefaultPlaceholderP99)
	rig := newPerfRig(t, perfFixedHandler())
	rig.warm(t)
	direct, via := rig.interleave(t, perfSamples())
	p50, p99 := perfAdded(direct, via)
	t.Logf("direct p50 %.3f ms p99 %.3f ms; through the tunnel p50 %.3f ms p99 %.3f ms; added p50 %.3f ms p99 %.3f ms (budget %.1f ms)",
		perfMS(perfPercentile(direct, 0.50)), perfMS(perfPercentile(direct, 0.99)),
		perfMS(perfPercentile(via, 0.50)), perfMS(perfPercentile(via, 0.99)),
		perfMS(p50), perfMS(p99), budget)
	if perfMS(p99) > budget {
		t.Fatalf("added p99 %.3f ms exceeds the %.1f ms budget", perfMS(p99), budget)
	}
}

// firstByte returns the time from sending the request to reading the first
// body byte.
func (r *perfRig) firstByte(c *http.Client, secret string) (time.Duration, error) {
	req, err := http.NewRequest(http.MethodGet, perfURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+secret)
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

// TestPerfBudget_PlaceholderStreamingTTFB asserts that the first chunk of a
// streamed response reaches the caller within the budget of the upstream's
// first chunk, while the upstream is still holding the rest.
func TestPerfBudget_PlaceholderStreamingTTFB(t *testing.T) {
	perfBudgetGate(t)
	budget := perfEnvFloat("KEYLATCH_PERF_TTFB_MS", perfDefaultTTFB)
	const gap = 300 * time.Millisecond
	rig := newPerfRig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(gap)
		_, _ = io.WriteString(w, "data: second\n\n")
	}))
	if _, err := rig.firstByte(rig.direct, realSecret); err != nil {
		t.Fatalf("direct warm-up: %v", err)
	}
	if _, err := rig.firstByte(rig.tunnel, rig.h.placeholder()); err != nil {
		t.Fatalf("tunnel warm-up: %v", err)
	}
	var direct, via []time.Duration
	for range 5 {
		d, err := rig.firstByte(rig.direct, realSecret)
		if err != nil {
			t.Fatalf("direct: %v", err)
		}
		v, err := rig.firstByte(rig.tunnel, rig.h.placeholder())
		if err != nil {
			t.Fatalf("tunnel: %v", err)
		}
		direct, via = append(direct, d), append(via, v)
	}
	dm, vm := perfPercentile(direct, 0.50), perfPercentile(via, 0.50)
	delta := vm - dm
	t.Logf("upstream first chunk %.3f ms; first byte through the tunnel %.3f ms; delta %.3f ms (budget %.1f ms)",
		perfMS(dm), perfMS(vm), perfMS(delta), budget)
	if perfMS(delta) > budget {
		t.Fatalf("first byte arrives %.3f ms after the upstream's, over the %.1f ms budget", perfMS(delta), budget)
	}
}
