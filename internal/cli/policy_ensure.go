package cli

import (
	"errors"
	"io/fs"
	"os"

	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// EnsureDefaultPolicy writes the default-deny policy `keylatch policy init`
// writes when no policy exists yet, so a gateway started from the UI does not
// refuse every request. An existing policy is never touched: replacing one is
// a change that needs a human at a terminal.
func EnsureDefaultPolicy(env llmcontext.Lookup) error {
	policyPath, policyDir := paths.Policy(env), paths.PolicyDir(env)
	for _, p := range []string{policyPath, policyDir} {
		if _, err := os.Stat(p); err == nil {
			return nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := saveDefaultDenyPolicy(policyPath); err != nil {
		return err
	}
	_, err := installPolicyDocuments(policyPath, policyDir)
	return err
}
