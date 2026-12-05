package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
)

// failAtOpen makes the audit log fail in the middle of a command: opens before
// the nth hand out a log that works, and from the nth on every log is closed,
// so its Ready and Log both fail. The log opened first is closed at the nth
// open too, as a log is that fails while a command runs.
func failAtOpen(t *testing.T, n int32) {
	t.Helper()
	_, open := capturedAudit(t)
	prev := openAuditLoggerFn
	var opens atomic.Int32
	var first *audit.Logger
	openAuditLoggerFn = func() (*audit.Logger, func(), error) {
		k := opens.Add(1)
		l := open()
		if k == 1 {
			first = l
		}
		if k >= n {
			if first != nil {
				_ = first.Close()
			}
			require.NoError(t, l.Close())
		}
		return l, func() { _ = l.Close() }, nil
	}
	t.Cleanup(func() { openAuditLoggerFn = prev })
}

func requireCLIFailure(t *testing.T, err error, code int, contains string) {
	t.Helper()
	var cliErr *CLIError
	require.True(t, errors.As(err, &cliErr), "err = %v", err)
	assert.Equal(t, code, cliErr.Code)
	assert.Contains(t, cliErr.Message, contains)
}

func TestApprovalIsNotAskedForWhileTheAuditLogIsDown(t *testing.T) {
	withAuditUnavailable(t)
	seen := presencetest.Record(t)
	_, err := requirePresence(context.Background(), presence.ActionPolicyChange, "change a rule")
	requireCLIFailure(t, err, exitcode.SecurityBlock, "audit log is not available")
	assert.Empty(t, *seen, "the person was asked to approve a change that cannot be recorded")
}

func TestAChangeWhoseRecordFailsIsReportedAsUnrecorded(t *testing.T) {
	_, open := capturedAudit(t)
	prev := openAuditLoggerFn
	openAuditLoggerFn = func() (*audit.Logger, func(), error) {
		l := open()
		require.NoError(t, l.Close())
		return l, func() {}, nil
	}
	t.Cleanup(func() { openAuditLoggerFn = prev })

	for name, rec := range map[string]error{
		"policy change":   recordPolicyChange(context.Background(), audit.OutcomeOK, "allow", "stripe", "digest", ""),
		"connect":         recordConnect(context.Background(), "stripe", "file", nil),
		"config backup":   recordConfigBackup(context.Background(), 3),
		"config restore":  recordConfigRestore(context.Background(), true, "digest", nil),
		"gateway apply":   recordGatewayApplyResult(context.Background(), []string{"listen"}, "", nil),
		"presence record": recordPresenceDecision(context.Background(), presence.ActionPolicyChange, presence.Proof{}, nil),
	} {
		require.Error(t, rec, name)
	}
	err := unrecordedChange("the policy was changed", errors.New("disk full"))
	requireCLIFailure(t, err, exitcode.OperationFailed, "the policy was changed, but the audit log could not record it")
	assert.NotContains(t, err.Error(), "disk full")
}

func TestPresenceApprovalIsRefusedWhenItsRecordFails(t *testing.T) {
	failAtOpen(t, 2)
	presencetest.Approve(t)
	_, err := requirePresence(context.Background(), presence.ActionPolicyChange, "change a rule")
	require.Error(t, err)
}

func TestBackupIsRefusedWhileTheAuditLogIsDown(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	withAuditUnavailable(t)
	archive := filepath.Join(t.TempDir(), "out.tar")
	_, _, err := caRun(t, nil, "config", "backup", "--output", archive)
	requireCLIFailure(t, err, exitcode.SecurityBlock, "nothing was changed")
	_, statErr := os.Stat(archive)
	assert.True(t, os.IsNotExist(statErr), "a backup was written without an audit trail")
}

func TestBackupFailsWhenItsRecordCannotBeWritten(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	failAtOpen(t, 2)
	archive := filepath.Join(t.TempDir(), "out.tar")
	_, _, err := caRun(t, nil, "config", "backup", "--output", archive)
	requireCLIFailure(t, err, exitcode.OperationFailed, "the backup was written, but the audit log could not record it")
}

func TestConnectionAddCustomIsRefusedWhileTheAuditLogIsDown(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	seen := presencetest.Record(t)
	withAuditUnavailable(t)
	out, _, err := caRun(t, strings.NewReader(customTestValue), customAddArgs("billing", "-f", "api_key=@-")...)
	requireCLIFailure(t, err, exitcode.SecurityBlock, "audit log is not available")
	assert.NotContains(t, out, "custom binding")
	assert.Empty(t, *seen, "a binding was put to the person while the log was down")

	// The same command with a log that works creates the binding.
	capturedAudit(t)
	out, errOut, err := caRun(t, strings.NewReader(customTestValue), customAddArgs("billing", "-f", "api_key=@-")...)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "custom binding created")
}

func TestConnectionAddCustomFailsWhenTheBindingCannotBeRecorded(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	presencetest.Approve(t)
	// The log works for the check at the start and fails while the person approves.
	failAtOpen(t, 3)
	_, _, err := caRun(t, strings.NewReader(customTestValue), customAddArgs("billing", "-f", "api_key=@-")...)
	require.Error(t, err)
	assert.NotEqual(t, 0, caExitCode(err))
}
