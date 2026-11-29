package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// EnsureDefaultPolicy writes the default-deny policy `keylatch policy init` writes when no policy exists, so a gateway started from the UI does not refuse every request; an existing policy is never touched.
func EnsureDefaultPolicy(env llmcontext.Lookup) error {
	policyPath, policyDir := paths.Policy(env), paths.PolicyDir(env)
	for _, p := range []string{policyPath, policyDir} {
		if _, err := os.Lstat(p); err == nil {
			if _, err := os.Stat(p); err != nil {
				return fmt.Errorf("policy path %s is a link that points nowhere; not writing through it", p)
			}
			return nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	// The rules file goes last: its presence marks the policy as complete, and a failed install is removed.
	examples := filepath.Join(filepath.Dir(policyPath), "policy.examples")
	_, examplesErr := os.Lstat(examples)
	rollback := func() {
		_ = os.RemoveAll(policyDir)
		if errors.Is(examplesErr, fs.ErrNotExist) {
			_ = os.RemoveAll(examples)
		}
	}
	if _, err := installPolicyDocuments(policyPath, policyDir); err != nil {
		rollback()
		return err
	}
	if err := saveDefaultDenyPolicy(policyPath); err != nil {
		rollback()
		return err
	}
	return nil
}
