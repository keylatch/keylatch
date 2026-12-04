// Command notices writes THIRD_PARTY_NOTICES.md: the licence texts of every
// third-party Go module, Rust crate and npm package that Keylatch ships.
//
//   - Go: the modules linked into keylatch, keylatchd and
//     docker-credential-keylatch for linux, darwin and windows (go list -deps).
//   - Rust: the crates the desktop app depends on, build dependencies included
//     and dev dependencies left out (cargo metadata on src-tauri).
//   - npm: the production dependencies of web/, which is bundled into the
//     binaries and the desktop app (read from web/node_modules, so run
//     `bun install --frozen-lockfile` in web/ first).
//
// Each package's licence files (LICENSE*, LICENCE*, COPYING*, NOTICE*,
// UNLICENSE*) are copied from its source. Identical texts are written once,
// followed by the packages that ship them. The crates' and npm packages'
// declared licences must be allowed by scripts/ci/licence-allowlist.txt (or a
// "source" exception in scripts/ci/licence-exceptions.txt); a package that
// declares none needs a hand-checked line in scripts/notices/declared.txt.
// The Go modules' licences are checked from the SBOM by
// scripts/ci/check-sbom-licences.sh.
//
// Usage: go run ./scripts/notices [-o THIRD_PARTY_NOTICES.md] [-check]
//
// With -check the file is generated in memory and compared with -o; a
// difference exits 1.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

var goCommands = []string{"./cmd/keylatch", "./cmd/keylatchd", "./cmd/docker-credential-keylatch"}

// goTargets are the release platforms; darwin is built with cgo.
var goTargets = []struct{ goos, cgo string }{{"linux", "0"}, {"darwin", "1"}, {"windows", "0"}}

const goTags = "embedded_ui,production,release"

type pkg struct {
	ecosystem string // Go, Rust, npm
	name      string
	version   string
	declared  string // SPDX expression the package declares; empty for Go
	dir       string
}

func (p pkg) purl() string {
	switch p.ecosystem {
	case "Go":
		return "pkg:golang/" + p.name + "@" + p.version
	case "Rust":
		return "pkg:cargo/" + p.name + "@" + p.version
	default:
		return "pkg:npm/" + strings.Replace(p.name, "@", "%40", 1) + "@" + p.version
	}
}

func main() {
	out := flag.String("o", "THIRD_PARTY_NOTICES.md", "file to write or compare")
	check := flag.Bool("check", false, "compare with the file instead of writing it")
	flag.Parse()
	if err := run(*out, *check); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

func run(out string, check bool) error {
	policy, err := loadPolicy("scripts/ci/licence-allowlist.txt", "scripts/ci/licence-exceptions.txt", "scripts/notices/declared.txt")
	if err != nil {
		return err
	}
	var all []pkg
	goPkgs, err := goModules()
	if err != nil {
		return fmt.Errorf("go modules: %w", err)
	}
	all = append(all, goPkgs...)
	crates, err := rustCrates("src-tauri")
	if err != nil {
		return fmt.Errorf("rust crates: %w", err)
	}
	all = append(all, crates...)
	npm, err := npmPackages("web")
	if err != nil {
		return fmt.Errorf("npm packages: %w", err)
	}
	all = append(all, npm...)

	var problems []string
	for _, p := range all {
		if p.ecosystem == "Go" {
			continue
		}
		if msg := policy.check(p); msg != "" {
			problems = append(problems, msg)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("%d package(s) fail the licence policy:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}

	doc, err := render(all, policy)
	if err != nil {
		return err
	}
	if check {
		have, err := os.ReadFile(out)
		if err != nil {
			return fmt.Errorf("%s: %w; generate it with go run ./scripts/notices", out, err)
		}
		if !bytes.Equal(normalizeNewlines(have), doc) {
			return fmt.Errorf("%s is out of date; regenerate it with go run ./scripts/notices", out)
		}
		fmt.Printf("notices: %s is up to date (%d packages)\n", out, len(all))
		return nil
	}
	if err := os.WriteFile(out, doc, 0o644); err != nil { //nolint:gosec // G306: a public notices file in the repository, meant to be world-readable
		return err
	}
	fmt.Printf("notices: wrote %s (%d packages)\n", out, len(all))
	return nil
}

// goModules lists the modules linked into the release binaries on every
// release platform.
func goModules() ([]pkg, error) {
	seen := map[string]pkg{}
	for _, t := range goTargets {
		args := append([]string{"list", "-deps", "-tags", goTags, "-json=Module"}, goCommands...)
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "GOOS="+t.goos, "CGO_ENABLED="+t.cgo)
		cmd.Stderr = os.Stderr
		raw, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list for %s: %w", t.goos, err)
		}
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
				return nil, err
			}
			m := e.Module
			if m == nil || m.Main {
				continue
			}
			p := pkg{ecosystem: "Go", name: m.Path, version: m.Version, dir: m.Dir}
			if m.Replace != nil {
				p.name, p.version, p.dir = m.Replace.Path, m.Replace.Version, m.Replace.Dir
			}
			seen[p.name+"@"+p.version] = p
		}
	}
	return values(seen), nil
}

// rustCrates lists the registry crates reachable from the workspace members
// through normal and build dependencies.
func rustCrates(dir string) ([]pkg, error) {
	cmd := exec.Command("cargo", "metadata", "--format-version", "1", "--locked")
	cmd.Dir = dir
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("cargo metadata: %w", err)
	}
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
					Pkg      string `json:"pkg"`
					DepKinds []struct {
						Kind *string `json:"kind"`
					} `json:"dep_kinds"`
				} `json:"deps"`
			} `json:"nodes"`
		} `json:"resolve"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	edges := map[string][]string{}
	for _, n := range meta.Resolve.Nodes {
		for _, d := range n.Deps {
			if slices.ContainsFunc(d.DepKinds, func(k struct {
				Kind *string `json:"kind"`
			}) bool {
				return k.Kind == nil || *k.Kind != "dev"
			}) {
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
	var out []pkg
	for _, p := range meta.Packages {
		if p.Source == nil || !reach[p.ID] {
			continue
		}
		declared := ""
		if p.License != nil {
			declared = *p.License
		}
		out = append(out, pkg{ecosystem: "Rust", name: p.Name, version: p.Version, declared: declared, dir: filepath.Dir(p.ManifestPath)})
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

// npmPackages walks the production dependency graph of web/ through its
// node_modules tree.
func npmPackages(dir string) ([]pkg, error) {
	root, err := readNPM(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, "node_modules")); err != nil {
		return nil, fmt.Errorf("%s/node_modules is missing: run bun install --frozen-lockfile in %s", dir, dir)
	}
	seen := map[string]pkg{}
	visited := map[string]bool{}
	type item struct{ from, name string }
	var queue []item
	for name := range root.Dependencies {
		queue = append(queue, item{dir, name})
	}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		pdir, ok := resolveNPM(dir, it.from, it.name)
		if !ok {
			if _, optional := root.OptionalDependencies[it.name]; optional {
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
		seen[m.Name+"@"+m.Version] = pkg{ecosystem: "npm", name: m.Name, version: m.Version, declared: npmLicence(m), dir: pdir}
		for name := range m.Dependencies {
			queue = append(queue, item{pdir, name})
		}
		for name := range m.OptionalDependencies {
			if _, ok := resolveNPM(dir, pdir, name); ok {
				queue = append(queue, item{pdir, name})
			}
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
	return m, json.Unmarshal(raw, &m)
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
		var types []string
		for _, l := range list {
			types = append(types, l.Type)
		}
		return strings.Join(types, " OR ")
	}
	return ""
}

// licenceFiles returns the licence texts at the top of a package's source.
func licenceFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var texts []string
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

func render(all []pkg, policy *policy) ([]byte, error) {
	sort.Slice(all, func(i, j int) bool {
		if all[i].ecosystem != all[j].ecosystem {
			return all[i].ecosystem < all[j].ecosystem
		}
		if all[i].name != all[j].name {
			return all[i].name < all[j].name
		}
		return all[i].version < all[j].version
	})
	type text struct {
		body  string
		users []string
	}
	texts := map[string]*text{}
	var order []string
	var missing []string
	var noFile []string
	for _, p := range all {
		files, err := licenceFiles(p.dir)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.purl(), err)
		}
		if len(files) == 0 {
			if p.ecosystem == "Go" {
				missing = append(missing, p.purl())
				continue
			}
			noFile = append(noFile, fmt.Sprintf("- %s %s %s: %s", p.ecosystem, p.name, p.version, policy.declaredFor(p)))
			continue
		}
		label := fmt.Sprintf("%s %s %s", p.ecosystem, p.name, p.version)
		if d := policy.declaredFor(p); d != "" {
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

func values(m map[string]pkg) []pkg {
	out := make([]pkg, 0, len(m))
	for _, p := range m {
		out = append(out, p)
	}
	return out
}
