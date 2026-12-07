//go:build unix

package brokerd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A failure while the new policy is put in place leaves the old policy as it
// was: the old policy.d comes back when policy.json cannot be replaced.
func TestReplaceFilesRollsBackWhenPolicyJSONCannotBeReplaced(t *testing.T) {
	dir := t.TempDir()
	p := &PolicyStore{Dir: dir}
	oldFile := filepath.Join(dir, policyDir, "github.json")
	if err := os.MkdirAll(filepath.Dir(oldFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldFile, []byte(`{"old":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// A non-empty directory where policy.json belongs makes the rename fail.
	blocker := filepath.Join(dir, policyFile)
	if err := os.MkdirAll(filepath.Join(blocker, "x"), 0o700); err != nil {
		t.Fatal(err)
	}

	err := p.replaceFiles(map[string][]byte{
		policyFile:                 []byte(`{"default_deny":true}`),
		policyDir + "/github.json": []byte(`{"new":true}`),
		policyDir + "/other.json":  []byte(`{"new":true}`),
	})
	if err == nil {
		t.Fatal("replaceFiles succeeded although policy.json could not be replaced")
	}
	got, rerr := os.ReadFile(oldFile)
	if rerr != nil || string(got) != `{"old":true}` {
		t.Fatalf("the old policy.d did not come back: %q, %v", got, rerr)
	}
	if _, serr := os.Stat(filepath.Join(dir, policyDir, "other.json")); serr == nil {
		t.Fatal("a file of the new policy.d was left behind")
	}
}

// With no policy.d before, a failed policy.json leaves none after: the new
// directory is taken out again, not left beside nothing.
func TestReplaceFilesLeavesNoNewPolicyDirWhenThereWasNoneBefore(t *testing.T) {
	dir := t.TempDir()
	p := &PolicyStore{Dir: dir}
	if err := os.MkdirAll(filepath.Join(dir, policyFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := p.replaceFiles(map[string][]byte{
		policyFile:                 []byte(`{"default_deny":true}`),
		policyDir + "/github.json": []byte(`{"new":true}`),
	})
	if err == nil {
		t.Fatal("replaceFiles succeeded although policy.json could not be replaced")
	}
	if strings.Contains(err.Error(), "inconsistent") {
		t.Fatalf("a clean rollback was reported as inconsistent: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, policyDir)); serr == nil {
		t.Fatal("a policy.d of the refused policy was left behind")
	}
}

func TestReplaceFilesSwapsTheWholePolicy(t *testing.T) {
	dir := t.TempDir()
	p := &PolicyStore{Dir: dir}
	if err := p.replaceFiles(map[string][]byte{
		policyFile:                 []byte(`{"default_deny":true}`),
		policyDir + "/github.json": []byte(`{"new":true}`),
	}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, policyDir, "github.json")); err != nil || string(b) != `{"new":true}` {
		t.Fatalf("policy.d/github.json = %q, %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, policyFile)); err != nil || string(b) != `{"default_deny":true}` {
		t.Fatalf("policy.json = %q, %v", b, err)
	}
}
