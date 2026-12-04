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
// The crates' and npm packages' declared licences must be allowed by
// scripts/ci/licence-allowlist.txt (or a "source" exception in
// scripts/ci/licence-exceptions.txt); a package that declares none needs a
// hand-checked line in scripts/notices/declared.txt. The Go modules' licences
// are checked from the SBOM by scripts/ci/check-sbom-licences.sh.
//
// Usage: go run ./scripts/notices [-o THIRD_PARTY_NOTICES.md] [-check]
//
// With -check the file is generated in memory and compared with -o; a
// difference exits 1. The work is done by package gen; this command only runs
// go list and cargo metadata.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"

	"github.com/keylatch/keylatch/scripts/notices/gen"
)

var goCommands = []string{"./cmd/keylatch", "./cmd/keylatchd", "./cmd/docker-credential-keylatch"}

// goTargets are the release platforms; darwin is built with cgo.
var goTargets = []struct{ goos, cgo string }{{"linux", "0"}, {"darwin", "1"}, {"windows", "0"}}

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
	policy, err := gen.LoadPolicy("scripts/ci/licence-allowlist.txt", "scripts/ci/licence-exceptions.txt", "scripts/notices/declared.txt")
	if err != nil {
		return err
	}
	seen := map[string]gen.Package{}
	for _, t := range goTargets {
		args := append([]string{"list", "-deps", "-tags", "embedded_ui,production,release", "-json=Module"}, goCommands...)
		raw, err := output(exec.Command("go", args...), "", "GOOS="+t.goos, "CGO_ENABLED="+t.cgo)
		if err != nil {
			return fmt.Errorf("go list for %s: %w", t.goos, err)
		}
		mods, err := gen.ParseGoList(raw)
		if err != nil {
			return err
		}
		for _, m := range mods {
			seen[m.Name+"@"+m.Version] = m
		}
	}
	all := make([]gen.Package, 0, len(seen))
	for _, m := range seen {
		all = append(all, m)
	}
	raw, err := output(exec.Command("cargo", "metadata", "--format-version", "1", "--locked"), "src-tauri")
	if err != nil {
		return fmt.Errorf("cargo metadata: %w", err)
	}
	crates, err := gen.ParseCargoMetadata(raw)
	if err != nil {
		return err
	}
	npm, err := gen.NPMPackages("web")
	if err != nil {
		return err
	}
	all = append(append(all, crates...), npm...)
	doc, err := gen.Generate(all, policy)
	if err != nil {
		return err
	}
	msg, err := gen.WriteOrCheck(out, doc, check, len(all))
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

func output(cmd *exec.Cmd, dir string, env ...string) ([]byte, error) {
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	cmd.Stderr = os.Stderr
	return cmd.Output()
}
