// Command benchgate reads benchstat output for two benchmark runs (base, then
// head) on stdin and exits 1 when any benchmark's time per operation got
// slower than the threshold with statistical significance.
//
//	go run golang.org/x/perf/cmd/benchstat base.txt head.txt | go run ./scripts/ci/benchgate -threshold 20
//
// Only the sec/op table is judged. The other tables (allocations, the p50 and
// p99 metrics the benchmarks report) are printed by benchstat for the reader.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// deltaRe matches the comparison cell of a benchstat row: "+6.67% (p=0.001 n=10)".
// A row without a significant difference shows "~ (p=0.343 n=10)" and does not match.
var deltaRe = regexp.MustCompile(`([+-][0-9]+(?:\.[0-9]+)?)%\s+\(p=([0-9.]+)\s+n=[^)]*\)\s*$`)

type finding struct {
	Name  string
	Delta float64
	P     float64
}

// regressions returns the sec/op rows slower than threshold percent at a
// p-value below alpha.
func regressions(r io.Reader, threshold, alpha float64) ([]finding, error) {
	var out []finding
	unit := ""
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.Contains(line, "│") || strings.Contains(line, "|") {
			if strings.Contains(line, "vs base") {
				unit = headerUnit(line)
			}
			continue
		}
		if unit != "sec/op" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] == "geomean" {
			continue
		}
		m := deltaRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		delta, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			return nil, fmt.Errorf("benchgate: delta %q: %w", m[1], err)
		}
		p, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			return nil, fmt.Errorf("benchgate: p-value %q: %w", m[2], err)
		}
		if delta > threshold && p < alpha {
			out = append(out, finding{Name: fields[0], Delta: delta, P: p})
		}
	}
	return out, sc.Err()
}

// headerUnit returns the unit named in the first column of a table header such
// as "│  sec/op  │  sec/op  vs base  │".
func headerUnit(line string) string {
	sep := "│"
	if !strings.Contains(line, sep) {
		sep = "|"
	}
	cols := strings.Split(line, sep)
	for _, c := range cols {
		if f := strings.Fields(c); len(f) > 0 {
			return f[0]
		}
	}
	return ""
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is main without the process: it returns 0 with no regression, 1 with
// one or more, and 2 on a usage or read error.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("benchgate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	threshold := fs.Float64("threshold", 20, "regression in percent that fails the run")
	alpha := fs.Float64("alpha", 0.05, "largest p-value that counts as a real difference")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	found, err := regressions(stdin, *threshold, *alpha)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	for _, f := range found {
		fmt.Fprintf(stdout, "regression: %s is %+.2f%% slower (p=%.3f), over the %.0f%% threshold\n", f.Name, f.Delta, f.P, *threshold)
	}
	if len(found) > 0 {
		return 1
	}
	fmt.Fprintf(stdout, "no sec/op regression over %.0f%%\n", *threshold)
	return 0
}
