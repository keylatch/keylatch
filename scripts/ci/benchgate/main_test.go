package main

import (
	"strings"
	"testing"
)

const sample = `goos: linux
goarch: amd64
pkg: github.com/keylatch/keylatch/internal/gateway
cpu: test cpu
                     │ base.txt  │            head.txt            │
                     │  sec/op   │   sec/op     vs base           │
GatewayDirect-4        21.35µ ± 1%   21.50µ ± 2%        ~ (p=0.481 n=10)
GatewayProxied-4       140.9µ ± 1%   190.3µ ± 2%  +35.06% (p=0.000 n=10)
GatewayAdded-4         160.3µ ± 1%   165.0µ ± 1%   +2.93% (p=0.002 n=10)
PlaceholderTunnel-4    369.2µ ± 1%   250.0µ ± 1%  -32.29% (p=0.000 n=10)
geomean                100.0µ        110.0µ       +10.00%

                     │  base.txt   │             head.txt             │
                     │    B/op     │     B/op      vs base            │
GatewayProxied-4       61.7Ki ± 0%   180.0Ki ± 0%  +191.70% (p=0.000 n=10)
`

func names(f []finding) []string {
	var out []string
	for _, x := range f {
		out = append(out, x.Name)
	}
	return out
}

func TestRegressionsFlagsOnlySlowerSecPerOpOverTheThreshold(t *testing.T) {
	got, err := regressions(strings.NewReader(sample), 20, 0.05)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "GatewayProxied-4" || got[0].Delta != 35.06 {
		t.Fatalf("got %+v, want only GatewayProxied-4 at +35.06%%", got)
	}
}

func TestRegressionsIgnoresInsignificantDifferences(t *testing.T) {
	in := strings.ReplaceAll(sample, "+35.06% (p=0.000 n=10)", "+35.06% (p=0.310 n=10)")
	got, err := regressions(strings.NewReader(in), 20, 0.05)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v; want none", got, err)
	}
}

func TestRegressionsHonoursTheThreshold(t *testing.T) {
	got, err := regressions(strings.NewReader(sample), 2, 0.05)
	if err != nil {
		t.Fatal(err)
	}
	if n := names(got); len(n) != 2 || n[0] != "GatewayProxied-4" || n[1] != "GatewayAdded-4" {
		t.Fatalf("got %v", n)
	}
}

func TestRegressionsToleratesCRLF(t *testing.T) {
	got, err := regressions(strings.NewReader(strings.ReplaceAll(sample, "\n", "\r\n")), 20, 0.05)
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestRegressionsOfEmptyInput(t *testing.T) {
	got, err := regressions(strings.NewReader(""), 20, 0.05)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}
