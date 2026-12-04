package main

import (
	"fmt"
	"os"
	"strings"
)

// policy holds the allowed SPDX ids, the reviewed "source" exceptions and the
// hand-checked licences of packages that declare none.
type policy struct {
	allowed    map[string]bool
	exceptions []exception
	declared   []declaredLine
}

type exception struct{ purlPrefix, id string }

type declaredLine struct{ purlPrefix, expr string }

func loadPolicy(allowlist, exceptions, declared string) (*policy, error) {
	p := &policy{allowed: map[string]bool{}}
	lines, err := listLines(allowlist)
	if err != nil {
		return nil, err
	}
	for _, f := range lines {
		p.allowed[f[0]] = true
	}
	lines, err = listLines(exceptions)
	if err != nil {
		return nil, err
	}
	for _, f := range lines {
		if len(f) < 3 {
			return nil, fmt.Errorf("%s: want scope | purl-prefix | spdx-id | reason: %q", exceptions, strings.Join(f, " | "))
		}
		if f[0] == "source" {
			p.exceptions = append(p.exceptions, exception{f[1], f[2]})
		}
	}
	lines, err = listLines(declared)
	if err != nil {
		return nil, err
	}
	for _, f := range lines {
		if len(f) < 3 {
			return nil, fmt.Errorf("%s: want purl-prefix | spdx-expression | reason: %q", declared, strings.Join(f, " | "))
		}
		p.declared = append(p.declared, declaredLine{f[0], f[1]})
	}
	return p, nil
}

// listLines reads a "|"-separated list, skipping comments and blank lines.
func listLines(path string) ([][]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out [][]string
	for _, l := range strings.Split(string(normalizeNewlines(raw)), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		fields := strings.Split(l, "|")
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		out = append(out, fields)
	}
	return out, nil
}

// declaredFor returns the licence the package declares, or the hand-checked
// one from declared.txt when it declares none.
func (p *policy) declaredFor(k pkg) string {
	if k.declared != "" {
		return k.declared
	}
	for _, d := range p.declared {
		if strings.HasPrefix(k.purl(), d.purlPrefix) {
			return d.expr
		}
	}
	return ""
}

// check returns an empty string when the package's licence is allowed.
func (p *policy) check(k pkg) string {
	expr := p.declaredFor(k)
	if expr == "" {
		return k.purl() + ": declares no licence; read it and add a line to scripts/notices/declared.txt"
	}
	ok, err := p.allows(expr, k.purl())
	if err != nil {
		return fmt.Sprintf("%s: licence %q: %v", k.purl(), expr, err)
	}
	if !ok {
		return fmt.Sprintf("%s: licence %q is not allowed", k.purl(), expr)
	}
	return ""
}

func (p *policy) allowsID(id, purl string) bool {
	if p.allowed[id] {
		return true
	}
	for _, e := range p.exceptions {
		if e.id == id && strings.HasPrefix(purl, e.purlPrefix) {
			return true
		}
	}
	return false
}

// allows evaluates an SPDX expression: AND binds tighter than OR, parentheses
// group, "X WITH exception" is allowed when X is, and the legacy "A/B" form
// some crates use means A OR B.
func (p *policy) allows(expr, purl string) (bool, error) {
	toks := tokenize(expr)
	ps := &parser{toks: toks, allow: func(id string) bool { return p.allowsID(id, purl) }}
	v, err := ps.or()
	if err != nil {
		return false, err
	}
	if ps.pos != len(toks) {
		return false, fmt.Errorf("unexpected %q", toks[ps.pos])
	}
	return v, nil
}

func tokenize(expr string) []string {
	expr = strings.NewReplacer("(", " ( ", ")", " ) ", "/", " OR ").Replace(expr)
	return strings.Fields(expr)
}

type parser struct {
	toks  []string
	pos   int
	allow func(string) bool
}

func (ps *parser) peek() string {
	if ps.pos < len(ps.toks) {
		return ps.toks[ps.pos]
	}
	return ""
}

func (ps *parser) or() (bool, error) {
	v, err := ps.and()
	if err != nil {
		return false, err
	}
	for strings.EqualFold(ps.peek(), "OR") {
		ps.pos++
		r, err := ps.and()
		if err != nil {
			return false, err
		}
		v = v || r
	}
	return v, nil
}

func (ps *parser) and() (bool, error) {
	v, err := ps.term()
	if err != nil {
		return false, err
	}
	for strings.EqualFold(ps.peek(), "AND") {
		ps.pos++
		r, err := ps.term()
		if err != nil {
			return false, err
		}
		v = v && r
	}
	return v, nil
}

func (ps *parser) term() (bool, error) {
	t := ps.peek()
	switch {
	case t == "":
		return false, fmt.Errorf("expression ends early")
	case t == "(":
		ps.pos++
		v, err := ps.or()
		if err != nil {
			return false, err
		}
		if ps.peek() != ")" {
			return false, fmt.Errorf("missing )")
		}
		ps.pos++
		return v, nil
	case t == ")" || strings.EqualFold(t, "AND") || strings.EqualFold(t, "OR") || strings.EqualFold(t, "WITH"):
		return false, fmt.Errorf("unexpected %q", t)
	}
	ps.pos++
	if strings.EqualFold(ps.peek(), "WITH") {
		ps.pos += 2
	}
	return ps.allow(t), nil
}
