package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
)

var grantIDLine = regexp.MustCompile(`grant id:\s+(\S+)`)

func issueGrant(t *testing.T, extra ...string) string {
	t.Helper()
	args := append([]string{"policy", "allow", "ci-bot", "openai", "--ttl", "15m", "--max-requests", "5"}, extra...)
	out, errOut, err := caRun(t, nil, args...)
	require.NoError(t, err, errOut)
	m := grantIDLine.FindStringSubmatch(out)
	require.NotNil(t, m, out)
	return m[1]
}

func TestPolicyAllowMaxRequestsIssuesAGrantThatListAndDenyManage(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	seen := presencetest.Record(t)

	// An absolute program and directory, so the scope is valid on every OS:
	// Windows accepts no bare program name and no slash-rooted directory.
	dir := t.TempDir()
	prog := filepath.Join(dir, "tool")
	require.NoError(t, os.WriteFile(prog, []byte("#!/bin/sh\n"), 0o755))
	command, cwd := prog+" *", filepath.Join(dir, "*")

	out, errOut, err := caRun(t, nil, "policy", "allow", "ci-bot", "openai", "--ttl", "15m", "--max-requests", "5", "--command", command, "--cwd", cwd)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "max uses:      5")
	assert.Contains(t, out, "expires at:")
	id := grantIDLine.FindStringSubmatch(out)[1]
	require.Len(t, *seen, 1)
	assert.Contains(t, (*seen)[0], fmt.Sprintf(`Grant "ci-bot" inject on "openai" for 15m0s (command %q, cwd %q, max uses 5)`, command, cwd))

	out, _, err = caRun(t, nil, "policy", "list")
	require.NoError(t, err)
	assert.Regexp(t, `ID\s+ACTOR\s+CONNECTION\s+CAPABILITY\s+EXPIRES`, out)
	assert.Regexp(t, id+`\s+ci-bot\s+openai\s+inject`, out)

	out, errOut, err = caRun(t, nil, "policy", "deny", id)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "grant "+id+" revoked")

	out, _, err = caRun(t, nil, "policy", "list")
	require.NoError(t, err)
	assert.NotContains(t, out, id, "a revoked grant is hidden")
	out, _, err = caRun(t, nil, "policy", "list", "--include-revoked")
	require.NoError(t, err)
	assert.Contains(t, out, id)
}

func TestGrantCreateRefusesBadTTL(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	presencetest.Approve(t)
	_, _, err := caRun(t, nil, "policy", "allow", "ci-bot", "openai", "--max-requests", "2", "--ttl", "soon")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid --ttl")

	_, _, err = caRun(t, nil, "policy", "allow", "ci-bot", "openai", "--max-requests", "2", "--ttl", "9999h")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--ttl must be at most")
	assert.Equal(t, exitcode.UserError, caExitCode(err))
}

func TestGrantCreateIsHumanOnly(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	presencetest.Approve(t)
	caSetLLMSession(t)
	_, _, err := caRun(t, nil, "policy", "allow", "ci-bot", "openai", "--max-requests", "2")
	assertSecurityBlock(t, err)
	assert.Contains(t, err.Error(), "not inside an agent session")
}

func TestGrantCreateAndRevokeNeedPresence(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	id := func() string { presencetest.Approve(t); return issueGrant(t) }()

	presencetest.NoTerminal(t)
	_, _, err := caRun(t, nil, "policy", "allow", "ci-bot", "openai", "--max-requests", "2")
	assertSecurityBlock(t, err)
	assert.Contains(t, err.Error(), "needs a human at an interactive terminal")

	_, _, err = caRun(t, nil, "policy", "deny", id)
	assertSecurityBlock(t, err)

	out, _, err := caRun(t, nil, "policy", "list")
	require.NoError(t, err)
	assert.Contains(t, out, id, "a refused revoke leaves the grant")
}
