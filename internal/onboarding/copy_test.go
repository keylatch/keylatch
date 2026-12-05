package onboarding

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestVaultChoicesOrderAndIDs(t *testing.T) {
	var ids []string
	for _, c := range VaultChoices() {
		ids = append(ids, c.ID)
	}
	if want := []string{"keychain", "1password", "bitwarden"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("vault choices = %v", ids)
	}
	if !VaultChoices()[0].Default || VaultChoices()[1].Default || VaultChoices()[2].Default {
		t.Error("only the OS keychain is the default")
	}
	for _, p := range []Path{PathCLI, PathDesktop} {
		if got := Text(p, StepVault).Choices; !reflect.DeepEqual(got, VaultChoices()) {
			t.Errorf("%s vault choices differ from the shared list", p)
		}
	}
	// Docker has no OS keychain; its choices keep the same order and ids.
	var docker []string
	for _, c := range Text(PathDocker, StepVault).Choices {
		docker = append(docker, c.ID)
	}
	if want := []string{"1password", "bitwarden"}; !reflect.DeepEqual(docker, want) {
		t.Errorf("docker vault choices = %v", docker)
	}
	for _, f := range SetupFlags() {
		if f.Flag == "--vault" && !reflect.DeepEqual(f.Values, ids) {
			t.Errorf("--vault values = %v, want %v", f.Values, ids)
		}
	}
}

func TestSetupFlagsAreTheApprovedOnes(t *testing.T) {
	var got []string
	for _, f := range SetupFlags() {
		got = append(got, f.Flag)
	}
	if want := []string{"--vault", "--connect", "--broker", "--agents", "--yes"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("flags = %v", got)
	}
}

func TestEveryStepHasCopyOnEveryPath(t *testing.T) {
	for _, p := range Paths() {
		for _, id := range Steps() {
			c := Text(p, id)
			if c.Title == "" {
				t.Errorf("%s/%s: no title", p, id)
			}
			if c.NotApplicable != "" {
				if p != PathDocker || id != StepBroker {
					t.Errorf("%s/%s: only the Docker broker step does not apply", p, id)
				}
				continue
			}
			if c.Prompt == "" || c.Hint == "" || c.Done == "" || c.Command == "" {
				t.Errorf("%s/%s: incomplete copy %+v", p, id, c)
			}
		}
	}
	if Text("tablet", StepVault).Title != "" || Text(PathCLI, "nap").Title != "" {
		t.Error("unknown path or step should give empty copy")
	}
}

func TestBrokerStepOffersInstallWithYesAsDefault(t *testing.T) {
	for _, p := range []Path{PathCLI, PathDesktop} {
		c := Text(p, StepBroker)
		if len(c.Choices) != 2 || c.Choices[0].ID != "yes" || !c.Choices[0].Default || c.Choices[1].Default {
			t.Errorf("%s: choices = %+v", p, c.Choices)
		}
		if strings.Contains(c.Prompt, "[") {
			t.Errorf("%s: prompt %q carries a terminal affordance; the CLI renders it from Choices", p, c.Prompt)
		}
	}
}

func TestCopyUsesProductLanguage(t *testing.T) {
	banned := regexp.MustCompile(`(?i)\b(todo|fixme|wave|phase|headless|backend)\b|\bWP[0-9]|--headless|--backend|audit-fix`)
	for _, s := range allCopy(t) {
		if banned.MatchString(s) {
			t.Errorf("banned wording in: %s", s)
		}
	}
	// Placeholder-shaped provider keys never appear in the copy.
	for _, s := range allCopy(t) {
		if regexp.MustCompile(`sk_|ghp_|AKIA`).MatchString(s) {
			t.Errorf("key-shaped text in: %s", s)
		}
	}
}

// The format printed by scripts/release/published-assets.sh.
const releaseAssets = `[
  {"platform": "darwin",  "artefact": "cli",     "published": true,  "signed": false},
  {"platform": "darwin",  "artefact": "desktop", "published": false, "signed": false},
  {"platform": "linux",   "artefact": "cli",     "published": true,  "signed": false},
  {"platform": "linux",   "artefact": "desktop", "published": true,  "signed": false},
  {"platform": "windows", "artefact": "cli",     "published": true,  "signed": true},
  {"platform": "windows", "artefact": "desktop", "published": true,  "signed": true}
]`

func TestAssets(t *testing.T) {
	a, err := ParseAssets(releaseAssets)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		goos            string
		desktop, signed bool
		suggest, hint   string
	}{
		{"darwin", false, false, "", hintTexts.Quarantine},
		{"linux", true, false, hintTexts.DesktopApp, ""},
		{"windows", true, true, hintTexts.DesktopApp, ""},
		{"freebsd", false, false, "", ""},
	}
	for _, tt := range tests {
		if got := a.DesktopPublished(tt.goos); got != tt.desktop {
			t.Errorf("%s: DesktopPublished = %v", tt.goos, got)
		}
		if got := a.CLISigned(tt.goos); got != tt.signed {
			t.Errorf("%s: CLISigned = %v", tt.goos, got)
		}
		if got := a.DesktopSuggestion(tt.goos); got != tt.suggest {
			t.Errorf("%s: suggestion = %q", tt.goos, got)
		}
		if got := a.UnsignedHint(tt.goos); got != tt.hint {
			t.Errorf("%s: hint = %q", tt.goos, got)
		}
	}
}

func TestAssetsWithoutAValueAreCautious(t *testing.T) {
	for _, in := range []string{"", "not json", `{"platform":"darwin"}`, `[{"platform":1}]`, "null", "[]"} {
		a, err := ParseAssets(in)
		if in == "" || in == "null" || in == "[]" {
			if err != nil {
				t.Errorf("%q: unexpected error %v", in, err)
			}
		} else if err == nil {
			t.Errorf("%q: expected an error", in)
		}
		for _, goos := range []string{"darwin", "linux", "windows"} {
			if a.DesktopPublished(goos) || a.CLISigned(goos) || a.DesktopSuggestion(goos) != "" {
				t.Errorf("%q/%s: not cautious", in, goos)
			}
		}
		if a.UnsignedHint("darwin") == "" || a.UnsignedHint("windows") == "" {
			t.Errorf("%q: unsigned hints must show", in)
		}
		if a.UnsignedHint("linux") != "" {
			t.Errorf("%q: Linux has no unsigned hint", in)
		}
	}
}

func TestBuildAssetsDoesNotPanicOnBadInput(t *testing.T) {
	old := PublishedAssetsJSON
	t.Cleanup(func() { PublishedAssetsJSON = old })
	for _, in := range []string{"", "{", "[1,2]", releaseAssets} {
		PublishedAssetsJSON = in
		a := BuildAssets()
		if in == releaseAssets && !a.DesktopPublished("linux") {
			t.Error("a valid value was not used")
		}
		if in != releaseAssets && a.DesktopPublished("linux") {
			t.Errorf("%q: a bad value suggested the desktop app", in)
		}
	}
}

func TestJSONIsDeterministicAndShaped(t *testing.T) {
	a, err := JSON()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := JSON()
	if string(a) != string(b) {
		t.Fatal("two runs differ")
	}
	var d struct {
		Steps  []string                              `json:"steps"`
		Paths  map[string]map[string]json.RawMessage `json:"paths"`
		Errors []struct{ Code, Next string }         `json:"errors"`
	}
	if err := json.Unmarshal(a, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Steps) != 6 || d.Steps[0] != "vault" || d.Steps[5] != "try" {
		t.Errorf("steps = %v", d.Steps)
	}
	if len(d.Paths) != 3 || len(d.Paths["docker"]) != 6 {
		t.Errorf("paths = %d", len(d.Paths))
	}
	if len(d.Errors) != len(Catalogue()) {
		t.Errorf("errors = %d", len(d.Errors))
	}
	if strings.Contains(string(a), "\\"+"u003c") {
		t.Error("angle brackets are escaped")
	}
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(rel))) //nolint:gosec // G304: repository file
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// TestOnboardingCopyJSONUpToDate keeps web/src/lib/onboardingCopy.json equal to
// the copy in this package.
func TestOnboardingCopyJSONUpToDate(t *testing.T) {
	want, err := JSON()
	if err != nil {
		t.Fatal(err)
	}
	if got := readRepoFile(t, JSONPath); got != string(want) {
		t.Fatalf("%s is out of date; regenerate it with: %s", JSONPath, Regenerate)
	}
}

// TestOnboardingSpecDocUpToDate keeps the generated part of docs/onboarding-spec.md
// equal to the copy in this package.
func TestOnboardingSpecDocUpToDate(t *testing.T) {
	doc := readRepoFile(t, DocsPath)
	want, ok := ReplaceDocsSection(doc)
	if !ok {
		t.Fatalf("%s needs the lines %s and %s", DocsPath, DocsBegin, DocsEnd)
	}
	if doc != want {
		t.Fatalf("%s is out of date; regenerate it with: %s", DocsPath, Regenerate)
	}
}
