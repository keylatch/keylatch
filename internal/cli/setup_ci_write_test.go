package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	kexec "github.com/keylatch/keylatch/internal/exec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetupCIWritesTheWorkflowAndTheSkeletonIntoTheWorkingDirectory(t *testing.T) {
	cdIsolate(t)
	dir := t.TempDir()
	t.Chdir(dir)

	out, _, err := caRun(t, nil, "setup", "ci", "--write")
	require.NoError(t, err)
	workflow := filepath.Join(dir, filepath.FromSlash(githubActionsWorkflowPath))
	assert.Contains(t, out, "Written: "+filepath.Join(dir, "keylatch.yaml"))
	assert.Contains(t, out, "Written: "+workflow)
	assert.NotContains(t, out, "GitHub Actions snippet (pass --write", "the snippet is saved, not printed")
	assert.Contains(t, out, "Get started: keylatch.dev/start")
	data, err := os.ReadFile(workflow)
	require.NoError(t, err)
	assert.Equal(t, githubActionsSnippet, string(data))
	_, err = os.ReadFile(filepath.Join(dir, "keylatch.yaml"))
	require.NoError(t, err)
}

func TestSetupCIKeepsExistingFilesUnlessForced(t *testing.T) {
	cdIsolate(t)
	dir := t.TempDir()
	t.Chdir(dir)
	workflow := filepath.Join(dir, filepath.FromSlash(githubActionsWorkflowPath))
	require.NoError(t, os.MkdirAll(filepath.Dir(workflow), 0o750))
	require.NoError(t, os.WriteFile(workflow, []byte("mine: workflow\n"), 0o600))
	require.NoError(t, os.WriteFile("keylatch.yaml", []byte("mine: config\n"), 0o600))

	out, _, err := caRun(t, nil, "setup", "ci", "--write")
	require.NoError(t, err)
	assert.Contains(t, out, "already exists at")
	assert.Contains(t, out, "already exists — skipping")
	got, _ := os.ReadFile(workflow)
	assert.Equal(t, "mine: workflow\n", string(got))
	got, _ = os.ReadFile("keylatch.yaml")
	assert.Equal(t, "mine: config\n", string(got))

	out, _, err = caRun(t, nil, "setup", "ci", "--write", "--force")
	require.NoError(t, err)
	assert.Equal(t, 2, strings.Count(out, "Written:"))
	got, _ = os.ReadFile(workflow)
	assert.Equal(t, githubActionsSnippet, string(got))
	got, _ = os.ReadFile("keylatch.yaml")
	assert.Equal(t, keylatchYAMLSkeleton, string(got))
}

func TestSetupCIWithoutWritePrintsTheSnippetIndented(t *testing.T) {
	cdIsolate(t)
	t.Chdir(t.TempDir())
	out, _, err := caRun(t, nil, "setup", "ci", "--config", "ci.yaml")
	require.NoError(t, err)
	assert.Contains(t, out, "GitHub Actions snippet (pass --write to save to "+githubActionsWorkflowPath+"):")
	first := strings.SplitN(githubActionsSnippet, "\n", 2)[0]
	assert.Contains(t, out, "  "+first+"\n")
	_, statErr := os.Stat(githubActionsWorkflowPath)
	assert.True(t, os.IsNotExist(statErr), "nothing is written to .github without --write")
}

func TestOPSigninHandsOffToTheOpCLIWhenNotSignedIn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake op CLI is a POSIX shell script")
	}
	cdIsolate(t)
	bin, dir := cdFakeVendor(t, "op")
	cdRespond(t, dir, "account-list", "", "not signed in", 1)
	cdRespond(t, dir, "signin-", "signed in\n", "", 0)

	cmd := newOPSigninCmd()
	var out, errOut strings.Builder
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	err := runOPSignin(t.Context(), cmd, func(string) string { return "" }, kexec.DefaultRunner, bin, true)
	require.NoError(t, err, errOut.String())
	assert.Contains(t, out.String(), "handing off to `op signin`")
	assert.Contains(t, out.String(), "signed in", "the op prompt output reaches the user")
	assert.Equal(t, []string{"account list --format=json", "signin"}, cdCalls(t, dir))

	cdRespond(t, dir, "signin-", "", "denied", 3)
	err = runOPSignin(t.Context(), cmd, func(string) string { return "" }, kexec.DefaultRunner, bin, true)
	require.Error(t, err)
	assert.Contains(t, errOut.String(), "op signin failed")
}
