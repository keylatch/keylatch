package runapproval

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/gateway/approval"
)

// downAudit is a log in its failed state.
type downAudit struct{}

func (downAudit) Emit(context.Context, audit.Event) error { return audit.ErrUnavailable }
func (downAudit) Ready() error                            { return audit.ErrUnavailable }

// writeFailAudit cannot tell whether it is ready; only its write fails.
type writeFailAudit struct{}

func (writeFailAudit) Emit(context.Context, audit.Event) error { return errors.New("disk full") }

func TestApprovalIsNotAskedForWhileTheAuditLogIsDown(t *testing.T) {
	w := newWorld(t)
	w.a.Audit = downAudit{}
	token, err := w.a.Approve(context.Background(), testPlan(), nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, audit.ErrUnavailable)
	assert.Equal(t, "the audit log is not available", err.Error())
	assert.Empty(t, token)
	pending, lerr := approval.List(context.Background(), w.dir)
	require.NoError(t, lerr)
	assert.Empty(t, pending, "no request was put in front of the person")
}

func TestApprovalIsNotGrantedWhenItsRecordCannotBeWritten(t *testing.T) {
	w := newWorld(t)
	w.a.Audit = writeFailAudit{}
	token, err := w.a.Approve(context.Background(), testPlan(), nil)
	require.Error(t, err)
	assert.Empty(t, token, "an approval that is not on record is not handed out")
}

func TestApprovalGrantIsWithheldWhenTheLogFailsAfterTheRequest(t *testing.T) {
	w := newWorld(t)
	log := &failAfter{n: 1}
	w.a.Audit = log
	w.human(t, func(ar *approval.ApprovalRequest) {
		require.NoError(t, approval.Approve(context.Background(), w.dir, ar.Token, approval.Digest(ar), w.priv))
	})
	token, err := w.a.Approve(context.Background(), testPlan(), nil)
	require.Error(t, err)
	assert.Empty(t, token)
}

// failAfter records n events, then fails.
type failAfter struct{ n int }

func (f *failAfter) Emit(context.Context, audit.Event) error {
	if f.n <= 0 {
		return errors.New("disk full")
	}
	f.n--
	return nil
}
