package cli_test

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/policy"
	"github.com/keylatch/keylatch/internal/testutil"
)

func runExplain(t *testing.T, args ...string) []byte {
	t.Helper()
	root := cli.NewRootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs(args)
	require.NoError(t, root.Execute())
	return out.Bytes()
}

func writeExplainPolicy(t *testing.T, p policy.Policy) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, policy.Save(path, p))
	t.Setenv("KEYLATCH_POLICY_PATH", path)
}

func TestExplainRun_Text(t *testing.T) {
	testutil.ClearLLMSessionEnv(t)
	writeExplainPolicy(t, policy.Policy{SchemaVersion: 1, Mode: policy.ModeEnforcing, DefaultDeny: false})

	out := string(runExplain(t, "policy", "explain", "--actor", "human-shell", "openai", "--", "ls"))
	assert.Contains(t, out, "decision:     allow")
	assert.Contains(t, out, "runtime:      gateway")
	assert.Contains(t, out, "residual risk:")
}
