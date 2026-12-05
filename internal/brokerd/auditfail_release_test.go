//go:build linux

package brokerd

import (
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
)

func TestServiceReleaseRefusedWhileAuditIsDown(t *testing.T) {
	r := newSvcRig(t)
	cap := r.enroll(t, nil).Service.Capability
	sw := &switchAudit{recorder: r.h.rec}
	r.h.srv.cfg.Audit = sw
	sw.down.Store(true)
	resp := r.release(t, 1000, "/system.slice/app.service", cap, host)
	requireUnavailable(t, "service.release", resp)
	if resp.Service != nil {
		t.Fatalf("a credential was released without a record: %+v", resp.Service)
	}
}

func enrollRequest(t *testing.T, r *svcRig) brokerapi.Request {
	t.Helper()
	return r.h.proven(t, r.uid, brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: &brokerapi.ServiceRequest{Connection: "app-db", Units: []string{"app.service"}, Scope: "system"}})
}

func TestServiceEnrollWritesNothingWhenItsIntentCannotBeRecorded(t *testing.T) {
	r := newSvcRig(t)
	sw := &switchAudit{recorder: r.h.rec}
	r.h.srv.cfg.Audit = sw
	req := enrollRequest(t, r)
	sw.failNth(1)
	resp := r.h.send(t, r.uid, req)
	requireUnavailable(t, "service.enroll", resp)
	if _, ok := r.h.srv.services().get(r.uid, "app-db"); ok {
		t.Fatal("an enrollment was stored before its intent was on record")
	}
}

func TestServiceEnrollIsRolledBackWhenItsOutcomeCannotBeRecorded(t *testing.T) {
	r := newSvcRig(t)
	sw := &switchAudit{recorder: r.h.rec}
	r.h.srv.cfg.Audit = sw
	req := enrollRequest(t, r)
	sw.failNth(2)
	resp := r.h.send(t, r.uid, req)
	requireUnavailable(t, "service.enroll", resp)
	if resp.Service != nil {
		t.Fatal("a capability left although its record failed")
	}
	if _, ok := r.h.srv.services().get(r.uid, "app-db"); ok {
		t.Fatal("the enrollment was kept")
	}

	// An earlier enrollment is what comes back.
	sw.failNth(0)
	if resp := r.h.send(t, r.uid, enrollRequest(t, r)); !resp.OK {
		t.Fatalf("enroll = %+v", resp)
	}
	before, _ := r.h.srv.services().get(r.uid, "app-db")
	req = r.h.proven(t, r.uid, brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: &brokerapi.ServiceRequest{Connection: "app-db", Units: []string{"tmp.service"}, Scope: "system", AllowTransient: true}})
	sw.failNth(2)
	requireUnavailable(t, "service.enroll", r.h.send(t, r.uid, req))
	after, ok := r.h.srv.services().get(r.uid, "app-db")
	if !ok || after.CapHash != before.CapHash || len(after.Units) != len(before.Units) {
		t.Fatalf("the earlier enrollment was not restored: %+v", after)
	}
}
