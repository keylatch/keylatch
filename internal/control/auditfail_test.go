//go:build !windows

package control

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/exitcode"
)

// unreadyAudit is a log in its failed state: it reports itself unavailable and
// counts the events it was asked to write.
type unreadyAudit struct{ emitted atomic.Int64 }

func (a *unreadyAudit) Emit(context.Context, audit.Event) error {
	a.emitted.Add(1)
	return audit.ErrUnavailable
}

func (*unreadyAudit) Ready() error { return audit.ErrUnavailable }

func TestRunSessionIsRefusedBeforeAnythingOpensWhileTheAuditLogIsDown(t *testing.T) {
	addr, _ := fakeGateway(t)
	log := &unreadyAudit{}
	_, vars := startDaemonWith(t, addr, streamScript, func(c *Config) { c.Audit = log })
	c, _ := NewClient(lookupOf(vars))

	resp, err := c.RunSession(RunRequest{Connection: "openrouter", Command: []string{"true"}})
	if err != nil || resp.OK || resp.Session != nil || resp.Credential != nil || resp.Code != CodeRefused {
		t.Fatalf("session with the audit log down: %+v %v", resp, err)
	}
	assert.Equal(t, exitcode.SecurityBlock, resp.ExitCode)
	assert.Zero(t, log.emitted.Load(), "the decision was refused before a session was decided or recorded")
}

func TestContainedRunIsRefusedBeforeApprovalWhileTheAuditLogIsDown(t *testing.T) {
	w := newContainedWorld(t)
	log := &unreadyAudit{}
	w.srv.cfg.Audit = log
	res := w.runRaw(w.request(), nil)
	assert.False(t, res.final.OK)
	assert.Equal(t, CodeRefused, res.final.Code)
	assert.Equal(t, exitcode.SecurityBlock, res.final.ExitCode)
	assert.Zero(t, w.launcher.started(), "no sandbox started")
	assert.Zero(t, log.emitted.Load(), "the run was refused before any decision was made")
}

func TestAuditRefusalDoesNotCarryTheCause(t *testing.T) {
	resp := auditRefusal(Response{}, fmt.Errorf("%w: /var/lib/keylatch/audit.log: input/output error", audit.ErrUnavailable))
	assert.Equal(t, CodeRefused, resp.Code)
	assert.NotContains(t, resp.Error, "/var/lib")
	assert.NotContains(t, resp.Error, "input/output")
	assert.Contains(t, resp.Error, "cannot record this decision")
}
