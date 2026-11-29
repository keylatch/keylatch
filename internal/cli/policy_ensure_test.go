package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func policyEnv(dir string) func(string) string {
	return func(k string) string {
		if k == "KEYLATCH_POLICY_PATH" {
			return filepath.Join(dir, "policy.json")
		}
		return ""
	}
}

func exists(t *testing.T, p string) bool {
	t.Helper()
	_, err := os.Lstat(p)
	return err == nil
}

func TestEnsureDefaultPolicyWritesTheDefaultWhenNoneExists(t *testing.T) {
	dir := t.TempDir()
	if err := EnsureDefaultPolicy(policyEnv(dir)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"policy.json", filepath.Join("policy.d", "_default.json"), "policy.examples"} {
		if !exists(t, filepath.Join(dir, p)) {
			t.Errorf("%s was not written", p)
		}
	}
}

func TestEnsureDefaultPolicyLeavesAnExistingPolicyAlone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte(`{"mine":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDefaultPolicy(policyEnv(dir)); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != `{"mine":true}` {
		t.Errorf("the existing policy was rewritten: %s", got)
	}
	if exists(t, filepath.Join(dir, "policy.d")) {
		t.Error("documents were added beside an existing policy")
	}
}

func TestEnsureDefaultPolicyLeavesADocumentDirectoryAlone(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "policy.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDefaultPolicy(policyEnv(dir)); err != nil {
		t.Fatal(err)
	}
	if exists(t, filepath.Join(dir, "policy.json")) {
		t.Error("a rules file was written next to documents the operator manages")
	}
}

func TestEnsureDefaultPolicyDoesNotWriteThroughADanglingLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.Symlink(target, filepath.Join(dir, "policy.json")); err != nil {
		t.Skip("symlinks are not available:", err)
	}
	if err := EnsureDefaultPolicy(policyEnv(dir)); err == nil {
		t.Error("a link that points nowhere must be reported")
	}
	if exists(t, target) {
		t.Error("the policy was written through the link")
	}
}

func TestEnsureDefaultPolicyRollsBackAFailedInstall(t *testing.T) {
	dir := t.TempDir()
	examples := filepath.Join(dir, "policy.examples")
	if err := os.WriteFile(examples, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDefaultPolicy(policyEnv(dir)); err == nil {
		t.Fatal("expected the examples directory to fail")
	}
	if exists(t, filepath.Join(dir, "policy.json")) || exists(t, filepath.Join(dir, "policy.d")) {
		t.Error("a failed install must leave no policy that a later call would treat as complete")
	}
	if got, _ := os.ReadFile(examples); string(got) != "not a directory" {
		t.Error("a file that was there before must not be removed")
	}
}
