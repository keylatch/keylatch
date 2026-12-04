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

func TestRegressionsReadsASCIITables(t *testing.T) {
	in := strings.ReplaceAll(sample, "│", "|")
	got, err := regressions(strings.NewReader(in), 20, 0.05)
	if err != nil || len(got) != 1 || got[0].Name != "GatewayProxied-4" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestRegressionsFailsOnAnOverlongLine(t *testing.T) {
	in := sample + strings.Repeat("x", 2<<20) + "\n"
	if _, err := regressions(strings.NewReader(in), 20, 0.05); err == nil {
		t.Fatal("want a read error for a line over the scanner limit")
	}
}

func TestHeaderUnit(t *testing.T) {
	for line, want := range map[string]string{
		"│  sec/op   │   sec/op     vs base   │": "sec/op",
		"|  B/op  |  B/op  vs base  |":           "B/op",
		"│ │":                                    "",
	} {
		if got := headerUnit(line); got != want {
			t.Errorf("headerUnit(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		name  string
		args  []string
		in    string
		code  int
		words string
	}{
		{"regression", []string{"-threshold", "20"}, sample, 1, "regression: GatewayProxied-4 is +35.06% slower"},
		{"clean", []string{"-threshold", "50"}, sample, 0, "no sec/op regression over 50%"},
		{"strict alpha", []string{"-alpha", "0.0001"}, strings.ReplaceAll(sample, "p=0.000", "p=0.010"), 0, "no sec/op regression"},
		{"bad flag", []string{"-nope"}, sample, 2, "flag provided but not defined"},
		{"read error", nil, sample + strings.Repeat("x", 2<<20) + "\n", 2, "token too long"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out, errs strings.Builder
			code := run(c.args, strings.NewReader(c.in), &out, &errs)
			if code != c.code {
				t.Fatalf("exit %d, want %d (stdout %q, stderr %q)", code, c.code, out.String(), errs.String())
			}
			if all := out.String() + errs.String(); !strings.Contains(all, c.words) {
				t.Fatalf("output %q does not mention %q", all, c.words)
			}
		})
	}
}

func TestRegressionsOfEmptyInput(t *testing.T) {
	got, err := regressions(strings.NewReader(""), 20, 0.05)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}
