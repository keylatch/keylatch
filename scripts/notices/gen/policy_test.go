package gen

import "testing"

func TestAllows(t *testing.T) {
	p := &Policy{
		allowed:    map[string]bool{"MIT": true, "Apache-2.0": true, "Unicode-3.0": true},
		exceptions: []exception{{"pkg:cargo/special@", "LGPL-2.1-or-later"}},
	}
	cases := []struct {
		expr, purl string
		want       bool
	}{
		{"MIT", "pkg:cargo/a@1", true},
		{"GPL-3.0-only", "pkg:cargo/a@1", false},
		{"MIT OR GPL-3.0-only", "pkg:cargo/a@1", true},
		{"MIT AND GPL-3.0-only", "pkg:cargo/a@1", false},
		{"(MIT OR Apache-2.0) AND Unicode-3.0", "pkg:cargo/a@1", true},
		{"(MIT OR Apache-2.0) AND GPL-2.0-only", "pkg:cargo/a@1", false},
		{"GPL-2.0-only OR MIT AND Apache-2.0", "pkg:cargo/a@1", true},
		{"MIT/Apache-2.0", "pkg:cargo/a@1", true},
		{"Apache-2.0 WITH LLVM-exception", "pkg:cargo/a@1", true},
		{"LGPL-2.1-or-later", "pkg:cargo/special@1", true},
		{"LGPL-2.1-or-later", "pkg:cargo/other@1", false},
		{"mit or Apache-2.0", "pkg:cargo/a@1", true},
	}
	for _, c := range cases {
		got, err := p.allows(c.expr, c.purl)
		if err != nil {
			t.Errorf("%q: %v", c.expr, err)
			continue
		}
		if got != c.want {
			t.Errorf("%q for %s = %v, want %v", c.expr, c.purl, got, c.want)
		}
	}
	for _, bad := range []string{"", "(MIT", "MIT AND", "OR MIT", "MIT )"} {
		if _, err := p.allows(bad, "pkg:cargo/a@1"); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func TestCleanText(t *testing.T) {
	got := cleanText([]byte("\r\nMIT License  \r\n\r\nCopyright\t\r\n\r\n"))
	if got != "MIT License\n\nCopyright" {
		t.Errorf("cleanText = %q", got)
	}
}

func TestDeclaredFor(t *testing.T) {
	p := &Policy{declared: []declaredLine{{"pkg:npm/quiet@", "MIT"}}}
	if got := p.DeclaredFor(Package{Ecosystem: "npm", Name: "quiet", Version: "1.0.0"}); got != "MIT" {
		t.Errorf("DeclaredFor = %q, want MIT", got)
	}
	if got := p.Check(Package{Ecosystem: "npm", Name: "silent", Version: "1.0.0"}); got == "" {
		t.Error("a package with no declared licence passed the check")
	}
}
