//go:build linux

package brokerd

import (
	"testing"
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
