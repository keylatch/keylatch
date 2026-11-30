package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/examples"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
)

// policyTestDir points the policy locations at a fresh directory and makes
// the process use the real enforcer, which the package default replaces with
// allow-all for tests that are not about policy.
func policyTestDir(t *testing.T) string {
	t.Helper()
	dir := presenceTestEnv(t)
	t.Setenv("KEYLATCH_POLICY_PATH", "")
	t.Cleanup(enforce.SetDefault(nil))
	return dir
}

func writeExampleDir(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	entries, err := examples.PolicyD.ReadDir("policy.d")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if len(names) > 0 && !contains(names, e.Name()) {
			continue
		}
		data, _ := examples.PolicyD.ReadFile("policy.d/" + e.Name())
		if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func storeDocs(t *testing.T) map[string]connpolicy.Document {
	t.Helper()
	docs, err := (connpolicy.Store{Dir: paths.PolicyDir(llmcontext.DefaultLookup)}).LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	return docs
}

func TestExamplesValidate(t *testing.T) {
	docs, err := exampleDocuments()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"*", "openrouter", "vercel", "stripe"} {
		if _, ok := docs[name]; !ok {
			t.Errorf("no example for connection %q", name)
		}
	}
	entries, _ := examples.PolicyD.ReadDir("policy.d")
	if len(entries) != 4 || len(docs) != 4 {
		t.Errorf("examples: %d files, %d connections; want 4 and 4", len(entries), len(docs))
	}
}

func TestPolicyAllowSummaryNamesTheRule(t *testing.T) {
	policyTestDir(t)
	seen := presencetest.Record(t)
	if _, err := runCLI(t, "policy", "allow", "dev", "stripe", "--capability", "inject", "--runtime", "gateway"); err != nil {
		t.Fatal(err)
	}
	if len(*seen) != 1 || !strings.Contains((*seen)[0], `"dev"`) || !strings.Contains((*seen)[0], `"stripe"`) || !strings.Contains((*seen)[0], "gateway") {
		t.Fatalf("summaries = %q", *seen)
	}
}

func TestPolicyCheckRejectsBadInput(t *testing.T) {
	policyTestDir(t)
	for _, args := range [][]string{
		{"policy", "check", "x", "--as", "root"},
		{"policy", "check", "x", "--as", "agent", "--runtime", "warp_drive"},
		{"policy", "check", "--as", "agent"},
		{"policy", "check", "a", "b", "--as", "agent"},
	} {
		_, err := runCLI(t, args...)
		if err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}
