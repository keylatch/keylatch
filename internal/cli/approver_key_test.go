package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/gateway/approval"
	"github.com/keylatch/keylatch/internal/testutil"
)

func runApprovalCmd(t *testing.T, args ...string) error {
	t.Helper()
	root := NewRootCommand()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetIn(bytes.NewReader(nil))
	root.SetArgs(args)
	return root.ExecuteContext(context.Background())
}

func requireCLICode(t *testing.T, err error, code int) {
	t.Helper()
	var cliErr *CLIError
	if !errors.As(err, &cliErr) {
		t.Fatalf("expected *CLIError, got %T: %v", err, err)
	}
	if cliErr.Code != code {
		t.Fatalf("exit code = %d, want %d (%s)", cliErr.Code, code, cliErr.Message)
	}
}

func requireStatus(t *testing.T, dir, token, want string) *approval.ApprovalRequest {
	t.Helper()
	ar, err := approval.Get(context.Background(), dir, token)
	if err != nil {
		t.Fatal(err)
	}
	if ar.Status != want {
		t.Fatalf("status = %q, want %q", ar.Status, want)
	}
	return ar
}

func approvalTestEnv(t *testing.T) string {
	t.Helper()
	dir, _ := setupApprovalDir(t)
	t.Setenv("KEYLATCH_APPROVALS_DIR", dir)
	testutil.ClearLLMSessionEnv(t)
	withInteractiveStdin(t, true)
	return dir
}

func TestDenyAllSignsEachDenial(t *testing.T) {
	dir := approvalTestEnv(t)
	pub := withApprover(t)
	first := createPendingApproval(t, dir)
	second := createPendingApproval(t, dir)

	if err := runApprovalCmd(t, "policy", "approvals", "--all", "--yes"); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{first, second} {
		requireStatus(t, dir, token, approval.StatusDenied)
		// A signed denial passes the signature check and fails on status.
		err := approval.Verify(context.Background(), dir, token, "hash123", pub)
		if err == nil || errors.Is(err, approval.ErrUnsigned) || !strings.Contains(err.Error(), "not approved") {
			t.Fatalf("Verify on a denial = %v", err)
		}
	}
}
