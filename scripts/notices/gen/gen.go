// Package gen builds THIRD_PARTY_NOTICES.md from the packages Keylatch ships:
// it reads `go list -deps -json=Module` output, `cargo metadata` output and a
// web/node_modules tree, checks the declared licences against the policy and
// writes each licence text once, followed by the packages that ship it.
package gen

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// Package is one third-party package.
type Package struct {
	Ecosystem string // Go, Rust, npm
	Name      string
	Version   string
	Declared  string // SPDX expression the package declares; empty for Go
	Dir       string // source directory holding its licence files
}

// PURL returns the package URL, the form the policy files match on.
func (p Package) PURL() string {
	switch p.Ecosystem {
	case "Go":
		return "pkg:golang/" + p.Name + "@" + p.Version
	case "Rust":
		return "pkg:cargo/" + p.Name + "@" + p.Version
	default:
		return "pkg:npm/" + strings.Replace(p.Name, "@", "%40", 1) + "@" + p.Version
	}
}

// ParseGoList reads the JSON stream `go list -deps -json=Module` prints and
// returns the modules other than the main one, replacements applied.
func ParseGoList(raw []byte) ([]Package, error) {
	seen := map[string]Package{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		var e struct {
			Module *struct {
				Path    string
				Version string
				Dir     string
				Main    bool
				Replace *struct {
					Path    string
					Version string
					Dir     string
				}
			}
		}
		if err := dec.Decode(&e); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("go list output: %w", err)
		}
		m := e.Module
		if m == nil || m.Main {
			continue
		}
		p := Package{Ecosystem: "Go", Name: m.Path, Version: m.Version, Dir: m.Dir}
		if m.Replace != nil {
			p.Name, p.Version, p.Dir = m.Replace.Path, m.Replace.Version, m.Replace.Dir
		}
		seen[p.Name+"@"+p.Version] = p
	}
	return values(seen), nil
}

type cargoDepKind struct {
	Kind *string `json:"kind"`
}

// ParseCargoMetadata reads `cargo metadata --format-version 1` output and
// returns the registry crates reachable from the workspace members through
// normal and build dependencies; dev dependencies are left out.
func ParseCargoMetadata(raw []byte) ([]Package, error) {
	var meta struct {
		Packages []struct {
			ID           string  `json:"id"`
			Name         string  `json:"name"`
			Version      string  `json:"version"`
			License      *string `json:"license"`
			Source       *string `json:"source"`
			ManifestPath string  `json:"manifest_path"`
		} `json:"packages"`
		WorkspaceMembers []string `json:"workspace_members"`
		Resolve          struct {
			Nodes []struct {
				ID   string `json:"id"`
				Deps []struct {
					Pkg      string         `json:"pkg"`
					DepKinds []cargoDepKind `json:"dep_kinds"`
				} `json:"deps"`
			} `json:"nodes"`
		} `json:"resolve"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, fmt.Errorf("cargo metadata output: %w", err)
	}
	edges := map[string][]string{}
	for _, n := range meta.Resolve.Nodes {
		for _, d := range n.Deps {
			if slices.ContainsFunc(d.DepKinds, func(k cargoDepKind) bool { return k.Kind == nil || *k.Kind != "dev" }) {
				edges[n.ID] = append(edges[n.ID], d.Pkg)
			}
		}
	}
	reach := map[string]bool{}
	queue := append([]string(nil), meta.WorkspaceMembers...)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if reach[id] {
			continue
		}
		reach[id] = true
		queue = append(queue, edges[id]...)
	}
	var out []Package
	for _, p := range meta.Packages {
		if p.Source == nil || !reach[p.ID] {
			continue
		}
		declared := ""
		if p.License != nil {
			declared = *p.License
		}
		out = append(out, Package{Ecosystem: "Rust", Name: p.Name, Version: p.Version, Declared: declared, Dir: filepath.Dir(p.ManifestPath)})
	}
	return out, nil
}

type npmManifest struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	License              json.RawMessage   `json:"license"`
	Licenses             json.RawMessage   `json:"licenses"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

// NPMPackages walks the production dependency graph of the project in dir
// through its node_modules tree. A missing optional dependency is skipped.
func NPMPackages(dir string) ([]Package, error) {
	root, err := readNPM(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, "node_modules")); err != nil {
		return nil, fmt.Errorf("%s/node_modules is missing: run bun install --frozen-lockfile in %s", dir, dir)
	}
	seen := map[string]Package{}
	visited := map[string]bool{}
	type item struct {
		from, name string
		optional   bool
	}
	var queue []item
	for name := range root.Dependencies {
		queue = append(queue, item{dir, name, false})
	}
	for name := range root.OptionalDependencies {
		queue = append(queue, item{dir, name, true})
	}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		pdir, ok := resolveNPM(dir, it.from, it.name)
		if !ok {
			if it.optional {
				continue
			}
			return nil, fmt.Errorf("%s is not installed under %s", it.name, it.from)
		}
		if visited[pdir] {
			continue
		}
		visited[pdir] = true
		m, err := readNPM(filepath.Join(pdir, "package.json"))
		if err != nil {
			return nil, err
		}
		seen[m.Name+"@"+m.Version] = Package{Ecosystem: "npm", Name: m.Name, Version: m.Version, Declared: npmLicence(m), Dir: pdir}
		for name := range m.Dependencies {
			queue = append(queue, item{pdir, name, false})
		}
		for name := range m.OptionalDependencies {
			queue = append(queue, item{pdir, name, true})
		}
	}
	return values(seen), nil
}

// resolveNPM finds name the way Node does: in node_modules next to the
// requiring package, then in each parent directory up to the project.
func resolveNPM(project, from, name string) (string, bool) {
	for d := from; ; d = filepath.Dir(d) {
		cand := filepath.Join(d, "node_modules", name)
		if st, err := os.Stat(filepath.Join(cand, "package.json")); err == nil && !st.IsDir() {
			return cand, true
		}
		if d == project || d == filepath.Dir(d) {
			return "", false
		}
	}
}

func readNPM(path string) (npmManifest, error) {
	var m npmManifest
	raw, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

func npmLicence(m npmManifest) string {
	var s string
	if json.Unmarshal(m.License, &s) == nil {
		return s
	}
	var obj struct{ Type string }
	if json.Unmarshal(m.License, &obj) == nil && obj.Type != "" {
		return obj.Type
	}
	var list []struct{ Type string }
	if json.Unmarshal(m.Licenses, &list) == nil && len(list) > 0 {
		types := make([]string, 0, len(list))
		for _, l := range list {
			types = append(types, l.Type)
		}
		return strings.Join(types, " OR ")
	}
	return ""
}

// licenceFiles returns the licence texts at the top of a package's source:
// files named LICENSE*, LICENCE*, COPYING*, NOTICE* or UNLICENSE*, in name order.
func licenceFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := strings.ToLower(e.Name())
		for _, prefix := range []string{"license", "licence", "copying", "notice", "unlicense"} {
			if strings.HasPrefix(n, prefix) {
				names = append(names, e.Name())
				break
			}
		}
	}
	sort.Strings(names)
	var texts []string
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		if t := cleanText(raw); t != "" {
			texts = append(texts, t)
		}
	}
	return texts, nil
}

func cleanText(raw []byte) string {
	lines := strings.Split(string(normalizeNewlines(raw)), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	return strings.Trim(strings.Join(lines, "\n"), "\n")
}

func normalizeNewlines(b []byte) []byte {
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
}

// Generate checks every Rust crate and npm package against the policy and
// renders the notices. The output depends only on the packages and their
// licence files, not on their order.
func Generate(all []Package, policy *Policy) ([]byte, error) {
	var problems []string
	for _, p := range all {
		if p.Ecosystem == "Go" {
			continue
		}
		if msg := policy.Check(p); msg != "" {
			problems = append(problems, msg)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("%d package(s) fail the licence policy:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
	return render(all, policy)
}

func render(in []Package, policy *Policy) ([]byte, error) {
	all := append([]Package(nil), in...)
	sort.Slice(all, func(i, j int) bool {
		if all[i].Ecosystem != all[j].Ecosystem {
			return all[i].Ecosystem < all[j].Ecosystem
		}
		if all[i].Name != all[j].Name {
			return all[i].Name < all[j].Name
		}
		return all[i].Version < all[j].Version
	})
	type text struct {
		body  string
		users []string
	}
	texts := map[string]*text{}
	var order, missing, noFile []string
	for _, p := range all {
		files, err := licenceFiles(p.Dir)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.PURL(), err)
		}
		if len(files) == 0 {
			if p.Ecosystem == "Go" {
				missing = append(missing, p.PURL())
				continue
			}
			noFile = append(noFile, fmt.Sprintf("- %s %s %s: %s", p.Ecosystem, p.Name, p.Version, policy.DeclaredFor(p)))
			continue
		}
		label := fmt.Sprintf("%s %s %s", p.Ecosystem, p.Name, p.Version)
		if d := policy.DeclaredFor(p); d != "" {
			label += " (" + d + ")"
		}
		for _, f := range files {
			sum := sha256.Sum256([]byte(f))
			key := hex.EncodeToString(sum[:])
			t, ok := texts[key]
			if !ok {
				t = &text{body: f}
				texts[key] = t
				order = append(order, key)
			}
			if !slices.Contains(t.users, label) {
				t.users = append(t.users, label)
			}
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("no licence file in these Go modules; read their licence and add it to the notices by hand before shipping them:\n  %s", strings.Join(missing, "\n  "))
	}
	sort.SliceStable(order, func(i, j int) bool { return texts[order[i]].users[0] < texts[order[j]].users[0] })

	var b bytes.Buffer
	w := bufio.NewWriter(&b)
	fmt.Fprintln(w, "# Third-party notices")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Keylatch includes the third-party software listed below. Each licence text is")
	fmt.Fprintln(w, "copied from the package's source and followed by the packages it covers.")
	fmt.Fprintln(w, "This file is generated by `go run ./scripts/notices`; do not edit it by hand.")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%d packages: the Go modules linked into keylatch, keylatchd and docker-credential-keylatch, the Rust crates of the desktop app, and the npm packages of the web interface.\n", len(all))
	if len(noFile) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "## Packages without a licence file")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "These packages ship no licence file; the licence they declare is listed.")
		fmt.Fprintln(w)
		for _, l := range noFile {
			fmt.Fprintln(w, l)
		}
	}
	for i, key := range order {
		t := texts[key]
		fmt.Fprintln(w)
		fmt.Fprintf(w, "## Licence text %d\n", i+1)
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Used by:")
		fmt.Fprintln(w)
		for _, u := range t.users {
			fmt.Fprintln(w, "- "+u)
		}
		fmt.Fprintln(w)
		fence := "```"
		for strings.Contains(t.body, fence) {
			fence += "`"
		}
		fmt.Fprintln(w, fence+"text")
		fmt.Fprintln(w, t.body)
		fmt.Fprintln(w, fence)
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// WriteOrCheck writes doc to path, or with check compares it with the file
// there and fails when they differ. It returns the message to print.
func WriteOrCheck(path string, doc []byte, check bool, count int) (string, error) {
	if check {
		have, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("%s: %w; generate it with go run ./scripts/notices", path, err)
		}
		if !bytes.Equal(normalizeNewlines(have), doc) {
			return "", fmt.Errorf("%s is out of date; regenerate it with go run ./scripts/notices", path)
		}
		return fmt.Sprintf("notices: %s is up to date (%d packages)", path, count), nil
	}
	if err := os.WriteFile(path, doc, 0o644); err != nil { //nolint:gosec // G306: a public notices file in the repository, meant to be world-readable
		return "", err
	}
	return fmt.Sprintf("notices: wrote %s (%d packages)", path, count), nil
}

func values(m map[string]Package) []Package {
	out := make([]Package, 0, len(m))
	for _, p := range m {
		out = append(out, p)
	}
	return out
}
