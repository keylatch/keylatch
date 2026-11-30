package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/policy"
)

func explainPolicyFile(t *testing.T, p policy.Policy) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, policy.Save(path, p))
	t.Setenv("KEYLATCH_POLICY_PATH", path)
}

func TestExplainPolicy_TextListsEveryCallerAndRuntime(t *testing.T) {
	cdIsolate(t)
	explainPolicyFile(t, policy.Policy{SchemaVersion: policy.SchemaVersion, Mode: policy.ModeEnforcing, DefaultDeny: true})

	res := cdExec(t, NewRootCommand(), nil, "policy", "explain")
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "policy: mode=enforcing default_deny=true rules=0")
	assert.Contains(t, res.out, "human-shell (")
	assert.Contains(t, res.out, "llm-session (")

	res = cdExec(t, NewRootCommand(), nil, "policy", "explain", "--actor", "llm-session")
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "llm-session (")
	assert.NotContains(t, res.out, "human-shell (")
}

func TestExplainPolicy_JSONForOneConnection(t *testing.T) {
	cdIsolate(t)
	explainPolicyFile(t, policy.Policy{SchemaVersion: policy.SchemaVersion, Mode: policy.ModeEnforcing, DefaultDeny: false})

	res := cdExec(t, NewRootCommand(), nil, "policy", "explain", "openai", "--json")
	require.NoError(t, res.e)
	var rep struct {
		Kind    string `json:"kind"`
		Callers []struct {
			Actor       string `json:"actor"`
			Connections []struct {
				Connection string `json:"connection"`
			} `json:"connections"`
		} `json:"callers"`
	}
	require.NoError(t, json.Unmarshal([]byte(res.out), &rep))
	assert.Equal(t, "policy", rep.Kind)
	require.NotEmpty(t, rep.Callers)
	for _, c := range rep.Callers {
		require.NotEmpty(t, c.Connections, c.Actor)
		assert.Equal(t, "openai", c.Connections[0].Connection)
	}
}

func TestExplainRun_JSONReportsTheDecision(t *testing.T) {
	cdIsolate(t)
	explainPolicyFile(t, policy.Policy{SchemaVersion: policy.SchemaVersion, Mode: policy.ModeEnforcing, DefaultDeny: false})

	res := cdExec(t, NewRootCommand(), nil, "policy", "explain", "openai", "--json", "--actor", "human-shell", "--cwd", t.TempDir(), "--", "ls", "-l")
	require.NoError(t, res.e)
	var rep map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.out), &rep))
	assert.Equal(t, "allow", rep["decision"])

	res = cdExec(t, NewRootCommand(), nil, "policy", "explain", "no-such-connection", "--", "ls")
	require.NoError(t, res.e, "an unknown connection is explained, not an error")
	assert.Contains(t, res.out, "decision:")
}

func TestExplain_RefusesBadArgumentsAndAnUnreadablePolicy(t *testing.T) {
	cdIsolate(t)
	explainPolicyFile(t, policy.Policy{SchemaVersion: policy.SchemaVersion, Mode: policy.ModeEnforcing})

	res := cdExec(t, NewRootCommand(), nil, "policy", "explain", "a", "b", "--", "ls")
	require.Error(t, res.e)
	assert.Contains(t, res.e.Error(), "usage: keylatch policy explain <connection> -- <command>")
	assert.Equal(t, exitcode.UserError, caExitCode(res.e))

	res = cdExec(t, NewRootCommand(), nil, "policy", "explain", "--", "ls")
	require.Error(t, res.e, "a command without a connection")

	broken := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(broken, []byte("{not json"), 0o600))
	t.Setenv("KEYLATCH_POLICY_PATH", broken)
	for _, args := range [][]string{{"policy", "explain"}, {"policy", "explain", "openai", "--", "ls"}} {
		res = cdExec(t, NewRootCommand(), nil, args...)
		require.Error(t, res.e, "%v", args)
		assert.Contains(t, res.e.Error(), "explain:", "%v", args)
	}
}

func TestExplainPolicy_MissingPolicyFileMeansDefaultDeny(t *testing.T) {
	cdIsolate(t)
	t.Setenv("KEYLATCH_POLICY_PATH", filepath.Join(t.TempDir(), "absent.json"))
	p, err := loadExplainPolicy(os.Getenv)
	require.NoError(t, err)
	assert.True(t, p.DefaultDeny)
	assert.Equal(t, policy.ModeEnforcing, p.Mode)
}
