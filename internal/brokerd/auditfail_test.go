//go:build unix

package brokerd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/runner"
)

// switchAudit records like the harness recorder until down is set, then fails
// the way a logger in its failed state does: Emit and Ready both return
// audit.ErrUnavailable.
type switchAudit struct {
	*recorder
	down atomic.Bool
}

func (a *switchAudit) Emit(ctx context.Context, e audit.Event) error {
	if a.down.Load() {
		return audit.ErrUnavailable
	}
	return a.recorder.Emit(ctx, e)
}

func (a *switchAudit) Ready() error {
	if a.down.Load() {
		return audit.ErrUnavailable
	}
	return nil
}

func newSwitchHarness(t *testing.T, mutate func(*Config)) (*harness, *switchAudit) {
	t.Helper()
	var sw *switchAudit
	h := newHarness(t, func(c *Config) {
		sw = &switchAudit{recorder: c.Audit.(*recorder)}
		c.Audit = sw
		if mutate != nil {
			mutate(c)
		}
	})
	return h, sw
}

func requireUnavailable(t *testing.T, what string, resp brokerapi.Response) {
	t.Helper()
	if resp.OK || resp.Code != brokerapi.CodeUnavailable {
		t.Fatalf("%s with the audit log down = %+v, want an unavailable refusal", what, resp)
	}
}

func TestSecretSetRefusedWhileAuditIsDown(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	req := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "svc/key", Value: []byte("v")})
	sw.down.Store(true)
	requireUnavailable(t, "secret.set", h.send(t, 1000, req))
	p, _ := h.srv.partition(context.Background(), 1000)
	if _, _, err := p.store.Get(context.Background(), "svc/key"); err == nil {
		t.Fatal("the secret was stored without a record")
	}
	sw.down.Store(false)
	if resp := h.send(t, 1000, h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "svc/key", Value: []byte("v")})); !resp.OK {
		t.Fatalf("secret.set with the log back = %+v", resp)
	}
}

func TestPolicyAcceptRefusedWhileAuditIsDown(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	files := map[string][]byte{"policy.json": []byte(`{}`)}
	req := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpPolicyAccept, Files: files})
	sw.down.Store(true)
	requireUnavailable(t, "policy.accept", h.send(t, 1000, req))
	p, _ := h.srv.partition(context.Background(), 1000)
	if on, _ := p.policy.onDisk(); len(on) != 0 {
		t.Fatalf("a policy was applied without a record: %v", on)
	}
}

func TestKeyRotationRefusedWhileAuditIsDown(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	before := h.srv.cfg.Keys.KeyID()
	req := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpRotateKeys})
	sw.down.Store(true)
	requireUnavailable(t, "keys.rotate", h.send(t, 1000, req))
	if h.srv.cfg.Keys.KeyID() != before {
		t.Fatal("the keys were rotated without a record")
	}
}

func TestPresenceProofNotIssuedWhileAuditIsDown(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	sw.down.Store(true)
	target := brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "svc/key", Value: []byte("v")}
	resp := h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpPresenceBegin, Target: &target})
	requireUnavailable(t, "presence.begin", resp)
	if resp.Proof != nil {
		t.Fatal("a proof was issued without a record")
	}
	if len(h.pres.subjects) != 0 {
		t.Fatal("the person was prompted although the decision could not be recorded")
	}
}

func TestPresenceProofNotIssuedWhenItsRecordFails(t *testing.T) {
	h := newHarness(t, nil)
	h.rec.mu.Lock()
	h.rec.fail = errors.New("disk full")
	h.rec.mu.Unlock()
	target := brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "svc/key", Value: []byte("v")}
	resp := h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpPresenceBegin, Target: &target})
	requireUnavailable(t, "presence.begin", resp)
	if resp.Proof != nil {
		t.Fatal("a proof was issued although its record failed")
	}
}

func TestApprovalPromptNotShownWhileAuditIsDown(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	sw.down.Store(true)
	err := h.srv.peerPresence(1000)(context.Background(), peerAs(1000, ""), "approve", "summary")
	if !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("peer presence with the audit log down = %v", err)
	}
	if len(h.pres.subjects) != 0 {
		t.Fatal("the person was prompted although the decision could not be recorded")
	}
}

func TestMachineIssueRefusedWhileAuditIsDown(t *testing.T) {
	h, sw := newSwitchHarness(t, nil)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	req := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpMachineIssue, Machine: &brokerapi.MachineRequest{
		Name: "ci-1", Domain: "apps", Caps: []string{"call"}, TTLSeconds: 3600, PublicKey: pub,
	}})
	sw.down.Store(true)
	resp := h.send(t, 1000, req)
	requireUnavailable(t, "machine.issue", resp)
	if resp.Machine != nil {
		t.Fatal("a certificate was issued without a record")
	}
}

func TestMachineCallRefusedWhileAuditIsDown(t *testing.T) {
	var sw *switchAudit
	r := &machineRig{uid: 1000}
	r.h, sw = newSwitchHarness(t, func(c *Config) {
		c.CallAction = func(_ context.Context, _, provider, action string, _ map[string]string, cred string) (*runner.ActionResult, error) {
			r.calls = append(r.calls, provider+"/"+action)
			r.creds = append(r.creds, cred)
			return &runner.ActionResult{StatusCode: 200, Body: []byte(`ok`)}, nil
		}
	})
	seedMachineSecret(t, r, "apps")
	machinePolicy(t, r, connpolicy.CallerRule{Allow: true})
	resp, _ := r.issue(t, "ci-1", "apps", []string{"call"}, 3600)
	p, err := r.principal(t, resp)
	if err != nil {
		t.Fatal(err)
	}
	sw.down.Store(true)
	res, err := (machineBackend{r.h.srv}).Call(context.Background(), p, gateway.MachineCall{Connection: machineProvider, Action: "list-models"})
	if !errors.Is(err, gateway.ErrMachineAuditUnavailable) {
		t.Fatalf("machine call with the audit log down = %+v, %v", res, err)
	}
	if len(r.calls) != 0 || len(r.creds) != 0 {
		t.Fatalf("the provider was called without a record: %v", r.calls)
	}
}

func TestMachineCallAnswerWithheldWhenItsRecordFails(t *testing.T) {
	r := newMachineRig(t)
	seedMachineSecret(t, r, "apps")
	machinePolicy(t, r, connpolicy.CallerRule{Allow: true})
	resp, _ := r.issue(t, "ci-1", "apps", []string{"call"}, 3600)
	p, err := r.principal(t, resp)
	if err != nil {
		t.Fatal(err)
	}
	r.h.rec.mu.Lock()
	r.h.rec.fail = errors.New("disk full")
	r.h.rec.mu.Unlock()
	res, err := (machineBackend{r.h.srv}).Call(context.Background(), p, gateway.MachineCall{Connection: machineProvider, Action: "list-models"})
	if !errors.Is(err, gateway.ErrMachineAuditUnavailable) || len(res.Body) != 0 {
		t.Fatalf("a call whose record failed answered: %+v, %v", res, err)
	}
}

func TestDaemonReportsAnAuditLogThatDoesNotCloseCleanly(t *testing.T) {
	var out error
	closeAudit(failingCloser{errors.New("fsync failed")}, &out)
	if out == nil {
		t.Fatal("the close error was dropped")
	}
	prior := errors.New("serve failed")
	out = prior
	closeAudit(failingCloser{errors.New("fsync failed")}, &out)
	if !errors.Is(out, prior) {
		t.Fatalf("the serve error was lost: %v", out)
	}
	out = nil
	closeAudit(failingCloser{}, &out)
	if out != nil {
		t.Fatalf("a clean close reported %v", out)
	}
}

type failingCloser struct{ err error }

func (c failingCloser) Close() error { return c.err }
