package gen

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// pkgDir makes a package source directory holding the given files.
func pkgDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		write(t, filepath.Join(dir, name), body)
	}
	return dir
}

func ids(pkgs []Package) []string {
	out := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		out = append(out, p.Name+"@"+p.Version)
	}
	slices.Sort(out)
	return out
}

func testPolicy(t *testing.T) *Policy {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "allow.txt"), "# allowed\r\nMIT\r\nApache-2.0\r\n")
	write(t, filepath.Join(dir, "exceptions.txt"), "image | pkg:npm/%40bitwarden/cli@ | GPL-3.0-only | image only\nsource | pkg:cargo/special@ | LGPL-2.1-or-later | reviewed\n")
	write(t, filepath.Join(dir, "declared.txt"), "pkg:cargo/quiet@ | MIT | read by hand\n")
	p, err := LoadPolicy(filepath.Join(dir, "allow.txt"), filepath.Join(dir, "exceptions.txt"), filepath.Join(dir, "declared.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPURL(t *testing.T) {
	for p, want := range map[Package]string{
		{Ecosystem: "Go", Name: "example.com/m", Version: "v1.0.0"}: "pkg:golang/example.com/m@v1.0.0",
		{Ecosystem: "Rust", Name: "serde", Version: "1.0.0"}:        "pkg:cargo/serde@1.0.0",
		{Ecosystem: "npm", Name: "@scope/pkg", Version: "2.0.0"}:    "pkg:npm/%40scope/pkg@2.0.0",
	} {
		if got := p.PURL(); got != want {
			t.Errorf("PURL = %q, want %q", got, want)
		}
	}
}

func TestParseGoList(t *testing.T) {
	raw := `{"Module":{"Path":"github.com/keylatch/keylatch","Main":true}}
{}
{"Module":{"Path":"example.com/a","Version":"v1.0.0","Dir":"/mod/a"}}
{"Module":{"Path":"example.com/a","Version":"v1.0.0","Dir":"/mod/a"}}
{"Module":{"Path":"example.com/old","Version":"v0.1.0","Dir":"/mod/old","Replace":{"Path":"example.com/fork","Version":"v0.2.0","Dir":"/mod/fork"}}}
`
	got, err := ParseGoList([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com/a@v1.0.0", "example.com/fork@v0.2.0"}; !slices.Equal(ids(got), want) {
		t.Fatalf("modules %v, want %v", ids(got), want)
	}
	for _, p := range got {
		if p.Name == "example.com/fork" && p.Dir != "/mod/fork" {
			t.Errorf("replacement dir %q, want /mod/fork", p.Dir)
		}
	}
	if _, err := ParseGoList([]byte(`{"Module":`)); err == nil {
		t.Error("truncated go list output: want an error")
	}
}

func TestParseCargoMetadata(t *testing.T) {
	raw := `{
  "packages": [
    {"id":"app","name":"app","version":"0.1.0","source":null,"manifest_path":"/ws/Cargo.toml"},
    {"id":"normal","name":"normal","version":"1.0.0","license":"MIT","source":"registry","manifest_path":"/reg/normal/Cargo.toml"},
    {"id":"build","name":"build","version":"1.0.0","license":"Apache-2.0","source":"registry","manifest_path":"/reg/build/Cargo.toml"},
    {"id":"dev","name":"dev","version":"1.0.0","license":"MIT","source":"registry","manifest_path":"/reg/dev/Cargo.toml"},
    {"id":"transitive","name":"transitive","version":"2.0.0","license":null,"source":"registry","manifest_path":"/reg/transitive/Cargo.toml"},
    {"id":"unused","name":"unused","version":"1.0.0","license":"MIT","source":"registry","manifest_path":"/reg/unused/Cargo.toml"}
  ],
  "workspace_members": ["app"],
  "resolve": {"nodes": [
    {"id":"app","deps":[
      {"pkg":"normal","dep_kinds":[{"kind":null}]},
      {"pkg":"build","dep_kinds":[{"kind":"build"}]},
      {"pkg":"dev","dep_kinds":[{"kind":"dev"}]}
    ]},
    {"id":"normal","deps":[{"pkg":"transitive","dep_kinds":[{"kind":null}]},{"pkg":"normal","dep_kinds":[{"kind":null}]}]}
  ]}
}`
	got, err := ParseCargoMetadata([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"build@1.0.0", "normal@1.0.0", "transitive@2.0.0"}; !slices.Equal(ids(got), want) {
		t.Fatalf("crates %v, want %v", ids(got), want)
	}
	for _, p := range got {
		switch p.Name {
		case "normal":
			// cargo reports native paths, and the crate's directory stays native.
			if p.Declared != "MIT" || p.Dir != filepath.FromSlash("/reg/normal") {
				t.Errorf("normal: %+v", p)
			}
		case "transitive":
			if p.Declared != "" {
				t.Errorf("a crate with a null licence declares %q", p.Declared)
			}
		}
	}
	if _, err := ParseCargoMetadata([]byte("not json")); err == nil {
		t.Error("bad cargo metadata: want an error")
	}
}

func TestNPMPackages(t *testing.T) {
	web := t.TempDir()
	write(t, filepath.Join(web, "package.json"), `{"name":"web","dependencies":{"a":"^1","@s/b":"^2"},"optionalDependencies":{"absent":"^1"},"devDependencies":{"vite":"^1"}}`)
	write(t, filepath.Join(web, "node_modules/a/package.json"), `{"name":"a","version":"1.0.0","license":"MIT","dependencies":{"c":"^3"},"optionalDependencies":{"gone":"^1"}}`)
	write(t, filepath.Join(web, "node_modules/a/node_modules/c/package.json"), `{"name":"c","version":"3.1.0","license":{"type":"Apache-2.0"}}`)
	write(t, filepath.Join(web, "node_modules/c/package.json"), `{"name":"c","version":"2.0.0","license":"MIT"}`)
	write(t, filepath.Join(web, "node_modules/@s/b/package.json"), `{"name":"@s/b","version":"2.0.0","licenses":[{"type":"MIT"},{"type":"Apache-2.0"}],"dependencies":{"c":"^2"}}`)
	write(t, filepath.Join(web, "node_modules/vite/package.json"), `{"name":"vite","version":"9.0.0","license":"MIT"}`)

	got, err := NPMPackages(web)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"@s/b@2.0.0", "a@1.0.0", "c@2.0.0", "c@3.1.0"}; !slices.Equal(ids(got), want) {
		t.Fatalf("packages %v, want %v (dev dependencies left out, nested copies resolved)", ids(got), want)
	}
	declared := map[string]string{}
	for _, p := range got {
		declared[p.Name+"@"+p.Version] = p.Declared
	}
	if declared["c@3.1.0"] != "Apache-2.0" || declared["@s/b@2.0.0"] != "MIT OR Apache-2.0" || declared["a@1.0.0"] != "MIT" {
		t.Errorf("declared licences %v", declared)
	}

	if _, err := NPMPackages(t.TempDir()); err == nil {
		t.Error("no package.json: want an error")
	}
	bare := t.TempDir()
	write(t, filepath.Join(bare, "package.json"), `{"name":"web","dependencies":{"a":"^1"}}`)
	if _, err := NPMPackages(bare); err == nil || !strings.Contains(err.Error(), "bun install") {
		t.Errorf("no node_modules: got %v, want the install hint", err)
	}
	if err := os.MkdirAll(filepath.Join(bare, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NPMPackages(bare); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Errorf("missing dependency: got %v", err)
	}
	write(t, filepath.Join(bare, "node_modules/a/package.json"), `{"name":`)
	if _, err := NPMPackages(bare); err == nil {
		t.Error("broken package.json: want an error")
	}
}

func TestLoadPolicyErrors(t *testing.T) {
	dir := t.TempDir()
	allow := filepath.Join(dir, "allow.txt")
	good := filepath.Join(dir, "good.txt")
	bad := filepath.Join(dir, "bad.txt")
	write(t, allow, "MIT\n")
	write(t, good, "# nothing\n")
	write(t, bad, "too | short\n")
	missing := filepath.Join(dir, "missing.txt")
	for name, args := range map[string][3]string{
		"missing allowlist":    {missing, good, good},
		"missing exceptions":   {allow, missing, good},
		"missing declared":     {allow, good, missing},
		"short exception line": {allow, bad, good},
		"short declared line":  {allow, good, bad},
	} {
		if _, err := LoadPolicy(args[0], args[1], args[2]); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestPolicyFromFiles(t *testing.T) {
	p := testPolicy(t)
	for _, c := range []struct {
		pkg  Package
		fail bool
	}{
		{Package{Ecosystem: "Rust", Name: "ok", Version: "1", Declared: "MIT OR Apache-2.0"}, false},
		{Package{Ecosystem: "Rust", Name: "special", Version: "1", Declared: "LGPL-2.1-or-later"}, false},
		{Package{Ecosystem: "npm", Name: "@bitwarden/cli", Version: "1", Declared: "GPL-3.0-only"}, true}, // image exceptions do not apply
		{Package{Ecosystem: "Rust", Name: "quiet", Version: "1"}, false},                                  // declared.txt supplies MIT
		{Package{Ecosystem: "Rust", Name: "silent", Version: "1"}, true},
		{Package{Ecosystem: "Rust", Name: "broken", Version: "1", Declared: "MIT AND"}, true},
	} {
		msg := p.Check(c.pkg)
		if (msg != "") != c.fail {
			t.Errorf("%s: check = %q, want failure %v", c.pkg.PURL(), msg, c.fail)
		}
	}
}

func TestGenerateDedupesAndIsDeterministic(t *testing.T) {
	p := testPolicy(t)
	mit := "MIT License\r\n\r\nCopyright (c) the authors   \r\n"
	shared := pkgDir(t, map[string]string{"LICENSE": mit})
	other := pkgDir(t, map[string]string{"LICENSE-MIT": mit, "LICENSE-APACHE": "Apache License\nVersion 2.0", "README.md": "not a licence"})
	fenced := pkgDir(t, map[string]string{"COPYING": "text with ``` inside"})
	all := []Package{
		{Ecosystem: "Go", Name: "example.com/a", Version: "v1.0.0", Dir: shared},
		{Ecosystem: "Rust", Name: "b", Version: "1.0.0", Declared: "MIT OR Apache-2.0", Dir: other},
		{Ecosystem: "npm", Name: "c", Version: "1.0.0", Declared: "MIT", Dir: fenced},
		{Ecosystem: "Rust", Name: "quiet", Version: "0.1.0", Dir: t.TempDir()},
	}
	doc, err := Generate(all, p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(doc)
	if n := strings.Count(s, "MIT License\n\nCopyright (c) the authors\n"); n != 1 {
		t.Errorf("the shared MIT text appears %d times, want once", n)
	}
	if n := strings.Count(s, "## Licence text "); n != 3 {
		t.Errorf("%d licence texts, want 3 (MIT, Apache, the fenced one)", n)
	}
	for _, want := range []string{
		"- Go example.com/a v1.0.0\n- Rust b 1.0.0 (MIT OR Apache-2.0)",
		"## Packages without a licence file",
		"- Rust quiet 0.1.0: MIT",
		"````text\ntext with ``` inside\n````",
		"4 packages:",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("notices lack %q", want)
		}
	}
	if strings.Contains(s, "\r") {
		t.Error("notices contain a carriage return")
	}

	reversed := slices.Clone(all)
	slices.Reverse(reversed)
	again, err := Generate(reversed, p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(doc, again) {
		t.Error("the output depends on the order of the packages")
	}
}

func TestGenerateRefuses(t *testing.T) {
	p := testPolicy(t)
	lic := pkgDir(t, map[string]string{"LICENSE": "x"})
	if _, err := Generate([]Package{
		{Ecosystem: "Rust", Name: "copyleft", Version: "1", Declared: "GPL-3.0-only", Dir: lic},
		{Ecosystem: "npm", Name: "silent", Version: "1", Dir: lic},
	}, p); err == nil || !strings.Contains(err.Error(), "2 package(s) fail") {
		t.Errorf("disallowed licences: got %v", err)
	}
	if _, err := Generate([]Package{{Ecosystem: "Go", Name: "example.com/nolicence", Version: "v1", Dir: t.TempDir()}}, p); err == nil ||
		!strings.Contains(err.Error(), "example.com/nolicence") {
		t.Errorf("Go module without a licence file: got %v", err)
	}
	if _, err := Generate([]Package{{Ecosystem: "Go", Name: "example.com/gone", Version: "v1", Dir: filepath.Join(t.TempDir(), "gone")}}, p); err == nil {
		t.Error("missing source directory: want an error")
	}
}

func TestWriteOrCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "NOTICES.md")
	doc := []byte("# Notices\n\nline\n")
	if _, err := WriteOrCheck(path, doc, true, 1); err == nil || !strings.Contains(err.Error(), "generate it") {
		t.Errorf("check before the file exists: got %v", err)
	}
	msg, err := WriteOrCheck(path, doc, false, 1)
	if err != nil || !strings.Contains(msg, "wrote") {
		t.Fatalf("write: %q, %v", msg, err)
	}
	if msg, err := WriteOrCheck(path, doc, true, 1); err != nil || !strings.Contains(msg, "up to date") {
		t.Errorf("check after write: %q, %v", msg, err)
	}
	write(t, path, strings.ReplaceAll(string(doc), "\n", "\r\n"))
	if _, err := WriteOrCheck(path, doc, true, 1); err != nil {
		t.Errorf("a CRLF checkout of the same text: %v", err)
	}
	write(t, path, "# Notices\n\nedited\n")
	if _, err := WriteOrCheck(path, doc, true, 1); err == nil || !strings.Contains(err.Error(), "out of date") {
		t.Errorf("drift: got %v", err)
	}
	if _, err := WriteOrCheck(filepath.Join(t.TempDir(), "no", "dir", "x.md"), doc, false, 1); err == nil {
		t.Error("write into a missing directory: want an error")
	}
}
