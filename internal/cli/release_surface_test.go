//go:build !experimental

package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/manifest"
)

// The release surface is everything a user of the release build can reach: the
// visible and hidden commands and flags, the manifest rows, the web pages and
// the installers. release-checks/surface.json lists each with the test that
// proves it; release-checks/check-surface.sh fails on an entry with none.
// release-checks/surface-proofs.json says which test proves what.
// KEYLATCH_UPDATE_SURFACE=1 rewrites surface.json; without it the test fails
// when the file no longer matches the build.

type surfaceFlag struct {
	Name string `json:"name"`
	Test string `json:"test"`
}

type surfaceCommand struct {
	Path   string        `json:"path"`
	Hidden bool          `json:"hidden"`
	Test   string        `json:"test"`
	Flags  []surfaceFlag `json:"flags"`
}

type surfaceRow struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Status   string `json:"status"`
	Test     string `json:"test"`
}

type surfacePage struct {
	Route string `json:"route"`
	Test  string `json:"test"`
}

type surfaceInstaller struct {
	Name string `json:"name"`
	Test string `json:"test"`
}

type releaseSurface struct {
	Commands   []surfaceCommand   `json:"commands"`
	Manifest   []surfaceRow       `json:"manifest"`
	Pages      []surfacePage      `json:"pages"`
	Installers []surfaceInstaller `json:"installers"`
}

type surfaceProofs struct {
	Commands   map[string]string `json:"commands"`
	Flags      map[string]string `json:"flags"`
	Manifest   map[string]string `json:"manifest"`
	Pages      map[string]string `json:"pages"`
	Installers map[string]string `json:"installers"`
}

var (
	webRoutePath  = regexp.MustCompile(`<Route\s[^>]*?\bpath="([^"]+)"`)
	webIndexRoute = regexp.MustCompile(`<Route\s+index\b`)
	installerHead = regexp.MustCompile(`(?m)^## (.+)$`)
)

func TestReleaseSurface(t *testing.T) {
	root := repoRoot(t)
	proofs := readSurfaceProofs(t, root)
	got := buildReleaseSurface(t, root, proofs)
	checkProofsExist(t, root, got, proofs)

	want, err := json.MarshalIndent(got, "", "  ")
	require.NoError(t, err)
	want = append(want, '\n')

	path := filepath.Join(root, "release-checks", "surface.json")
	if os.Getenv("KEYLATCH_UPDATE_SURFACE") == "1" {
		require.NoError(t, os.WriteFile(path, want, 0o644)) //nolint:gosec // G306: a repository file
		return
	}
	have, err := os.ReadFile(path) //nolint:gosec // G304: repository file
	require.NoError(t, err)
	require.True(t, bytes.Equal(bytes.ReplaceAll(have, []byte("\r\n"), []byte("\n")), want),
		"release-checks/surface.json is out of date; run: KEYLATCH_UPDATE_SURFACE=1 go test ./internal/cli -run TestReleaseSurface")
}

func readSurfaceProofs(t *testing.T, root string) surfaceProofs {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "release-checks", "surface-proofs.json")) //nolint:gosec // G304: repository file
	require.NoError(t, err)
	var p surfaceProofs
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(&p))
	return p
}

func buildReleaseSurface(t *testing.T, root string, p surfaceProofs) releaseSurface {
	t.Helper()
	var s releaseSurface

	rootCmd := cli.NewRootCommand()
	rootCmd.InitDefaultHelpCmd()
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		entry := surfaceCommand{Path: c.CommandPath(), Hidden: c.Hidden, Test: commandProof(p, c.CommandPath()), Flags: []surfaceFlag{}}
		visit := func(f *pflag.Flag) {
			if f.Hidden {
				return
			}
			test := p.Flags[c.CommandPath()+" --"+f.Name]
			if test == "" {
				test = entry.Test
			}
			entry.Flags = append(entry.Flags, surfaceFlag{Name: "--" + f.Name, Test: test})
		}
		c.LocalNonPersistentFlags().VisitAll(visit)
		if c.Parent() == nil {
			c.PersistentFlags().VisitAll(visit)
		}
		s.Commands = append(s.Commands, entry)
		subs := append([]*cobra.Command(nil), c.Commands()...)
		sort.SliceStable(subs, func(i, j int) bool { return subs[i].Name() < subs[j].Name() })
		for _, sub := range subs {
			walk(sub)
		}
	}
	walk(rootCmd)

	for _, e := range manifest.Current().Entries {
		s.Manifest = append(s.Manifest, surfaceRow{ID: e.ID, Category: string(e.Category), Status: string(e.Status), Test: p.Manifest[e.ID]})
	}

	app, err := os.ReadFile(filepath.Join(root, "web", "src", "App.tsx")) //nolint:gosec // G304: repository file
	require.NoError(t, err)
	var routes []string
	if webIndexRoute.Match(app) {
		routes = append(routes, "/")
	}
	for _, m := range webRoutePath.FindAllStringSubmatch(string(app), -1) {
		if m[1] == "*" || m[1] == "/*" {
			continue
		}
		routes = append(routes, "/"+strings.TrimPrefix(m[1], "/"))
	}
	sort.Strings(routes)
	for _, r := range routes {
		s.Pages = append(s.Pages, surfacePage{Route: r, Test: p.Pages[r]})
	}

	readme, err := os.ReadFile(filepath.Join(root, "installers", "README.md")) //nolint:gosec // G304: repository file
	require.NoError(t, err)
	for _, m := range installerHead.FindAllStringSubmatch(lf(readme), -1) {
		s.Installers = append(s.Installers, surfaceInstaller{Name: m[1], Test: p.Installers[m[1]]})
	}
	return s
}

// commandProof is the test of the command itself or, when it has none, of its
// nearest ancestor below the root that has one, so a command group can name one
// test for its subcommands. The root's test never covers another command.
func commandProof(p surfaceProofs, path string) string {
	if t := p.Commands[path]; t != "" {
		return t
	}
	for {
		i := strings.LastIndex(path, " ")
		if i < 0 {
			return ""
		}
		path = path[:i]
		if !strings.Contains(path, " ") {
			return ""
		}
		if t := p.Commands[path]; t != "" {
			return t
		}
	}
}

// checkProofsExist fails when a proof names a file or a Go test that is not in
// the repository, and when a proof names an entry the build does not have.
func checkProofsExist(t *testing.T, root string, s releaseSurface, p surfaceProofs) {
	t.Helper()
	known := map[string]map[string]bool{"commands": {}, "flags": {}, "manifest": {}, "pages": {}, "installers": {}}
	for _, c := range s.Commands {
		known["commands"][c.Path] = true
		for _, f := range c.Flags {
			known["flags"][c.Path+" "+f.Name] = true
		}
	}
	for _, r := range s.Manifest {
		known["manifest"][r.ID] = true
	}
	for _, r := range s.Pages {
		known["pages"][r.Route] = true
	}
	for _, r := range s.Installers {
		known["installers"][r.Name] = true
	}
	for kind, m := range map[string]map[string]string{"commands": p.Commands, "flags": p.Flags, "manifest": p.Manifest, "pages": p.Pages, "installers": p.Installers} {
		for name, proof := range m {
			require.True(t, known[kind][name], "surface-proofs.json names %s %q, which the release build does not have", kind, name)
			require.NoError(t, proofExists(root, proof), "%s %q", kind, name)
		}
	}
}

// proofExists accepts "path" (the file exists) or "dir:TestName" (a _test.go
// file in dir declares TestName).
func proofExists(root, proof string) error {
	path, name, isTest := strings.Cut(proof, ":")
	if !isTest {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(path))); err != nil {
			return fmt.Errorf("proof file %s: %w", path, err)
		}
		return nil
	}
	files, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(path), "*_test.go"))
	if err != nil {
		return err
	}
	decl := regexp.MustCompile(`(?m)^func ` + regexp.QuoteMeta(name) + `\(`)
	for _, f := range files {
		data, err := os.ReadFile(f) //nolint:gosec // G304: repository file
		if err != nil {
			return err
		}
		if decl.Match(data) {
			return nil
		}
	}
	return fmt.Errorf("no test %s in %s", name, path)
}
