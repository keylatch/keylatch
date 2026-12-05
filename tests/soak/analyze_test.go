//go:build soak

package soak

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// median returns the middle value of v, or the mean of the two middle values.
func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// sample is one reading of the process after a garbage collection.
type sample struct {
	at         time.Duration
	heap       float64 // HeapInuse in bytes
	goroutines float64
}

// limits are the growth the soak tolerates.
type limits struct {
	warmup         time.Duration
	heapGrowthPct  float64
	heapSlackBytes float64
	goroutineSlack float64
	baseGoroutines float64
}

// edgeSamples is how many samples make up the first and last 10% of n.
func edgeSamples(n int) int {
	return max(3, (n+9)/10)
}

// analyze compares the median of the last tenth of the samples taken after the
// warm-up with the median of the first tenth, and the goroutine count of the
// last tenth with the count before any traffic. It returns one line per limit
// that was exceeded.
func analyze(samples []sample, l limits) []string {
	var kept []sample
	for _, s := range samples {
		if s.at >= l.warmup {
			kept = append(kept, s)
		}
	}
	k := edgeSamples(len(kept))
	if len(kept) < 2*k {
		return []string{fmt.Sprintf("too few samples after the warm-up to judge growth: %d", len(kept))}
	}
	pick := func(part []sample, f func(sample) float64) float64 {
		v := make([]float64, len(part))
		for i, s := range part {
			v[i] = f(s)
		}
		return median(v)
	}
	heap := func(s sample) float64 { return s.heap }
	gor := func(s sample) float64 { return s.goroutines }
	first, last := kept[:k], kept[len(kept)-k:]

	var problems []string
	h0, h1 := pick(first, heap), pick(last, heap)
	if growth := h1 - h0; growth > h0*l.heapGrowthPct/100 && growth > l.heapSlackBytes {
		problems = append(problems, fmt.Sprintf("heap in use grew from %.2f MiB to %.2f MiB (median of the first and last tenth after the warm-up), over %.0f%% and %.2f MiB",
			h0/(1<<20), h1/(1<<20), l.heapGrowthPct, l.heapSlackBytes/(1<<20)))
	}
	if g := pick(last, gor); g > l.baseGoroutines+l.goroutineSlack {
		problems = append(problems, fmt.Sprintf("goroutines did not return to the baseline: %.0f in the last tenth against %.0f before traffic, slack %.0f",
			g, l.baseGoroutines, l.goroutineSlack))
	}
	return problems
}

func TestAnalyzeAcceptsSteadyState(t *testing.T) {
	var s []sample
	for i := range 100 {
		s = append(s, sample{at: time.Duration(i) * time.Second, heap: 10e6 + float64(i%3)*1e5, goroutines: 12})
	}
	if p := analyze(s, limits{warmup: 10 * time.Second, heapGrowthPct: 20, heapSlackBytes: 1 << 20, goroutineSlack: 5, baseGoroutines: 10}); len(p) != 0 {
		t.Fatalf("steady state reported: %v", p)
	}
}

func TestAnalyzeIgnoresGrowthInsideTheWarmup(t *testing.T) {
	var s []sample
	for i := range 100 {
		heap := 10e6
		if i < 10 {
			heap = 40e6
		}
		s = append(s, sample{at: time.Duration(i) * time.Second, heap: heap, goroutines: 10})
	}
	if p := analyze(s, limits{warmup: 10 * time.Second, heapGrowthPct: 20, heapSlackBytes: 1 << 20, goroutineSlack: 5, baseGoroutines: 10}); len(p) != 0 {
		t.Fatalf("warm-up growth reported: %v", p)
	}
}

func TestAnalyzeReportsHeapGrowth(t *testing.T) {
	var s []sample
	for i := range 100 {
		s = append(s, sample{at: time.Duration(i) * time.Second, heap: 10e6 + float64(i)*1e5, goroutines: 10})
	}
	p := analyze(s, limits{warmup: 10 * time.Second, heapGrowthPct: 20, heapSlackBytes: 1 << 20, goroutineSlack: 5, baseGoroutines: 10})
	if len(p) != 1 || !strings.Contains(p[0], "heap in use grew") {
		t.Fatalf("got %v", p)
	}
}

func TestAnalyzeToleratesSmallAbsoluteHeapGrowth(t *testing.T) {
	var s []sample
	for i := range 100 {
		heap := 2e6
		if i > 80 {
			heap = 2.8e6
		}
		s = append(s, sample{at: time.Duration(i) * time.Second, heap: heap, goroutines: 10})
	}
	if p := analyze(s, limits{warmup: 10 * time.Second, heapGrowthPct: 20, heapSlackBytes: 1 << 20, goroutineSlack: 5, baseGoroutines: 10}); len(p) != 0 {
		t.Fatalf("growth under the slack reported: %v", p)
	}
}

func TestAnalyzeReportsLeakedGoroutines(t *testing.T) {
	var s []sample
	for i := range 100 {
		s = append(s, sample{at: time.Duration(i) * time.Second, heap: 10e6, goroutines: 10 + float64(i)})
	}
	p := analyze(s, limits{warmup: 10 * time.Second, heapGrowthPct: 20, heapSlackBytes: 1 << 20, goroutineSlack: 5, baseGoroutines: 10})
	if len(p) != 1 || !strings.Contains(p[0], "goroutines") {
		t.Fatalf("got %v", p)
	}
}

func TestAnalyzeNeedsEnoughSamples(t *testing.T) {
	s := []sample{{at: time.Minute, heap: 1, goroutines: 1}}
	if p := analyze(s, limits{}); len(p) != 1 {
		t.Fatalf("got %v", p)
	}
}
