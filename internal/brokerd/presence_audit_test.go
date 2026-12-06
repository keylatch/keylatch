package brokerd

import (
	"context"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
)

type recordingEmitter struct{ events []audit.Event }

func (r *recordingEmitter) Emit(_ context.Context, e audit.Event) error {
	r.events = append(r.events, e)
	return nil
}

type answeringMethod struct{}

func (answeringMethod) Name() string                                          { return "fake" }
func (answeringMethod) AnswerKind(Subject) string                             { return "authorization" }
func (answeringMethod) Verify(context.Context, Subject, string, string) error { return nil }

// The audit event of a presence decision names the kind of answer and the
// program that asked, and never the answer.
func TestPresenceDecisionAuditsTheAnswerKindAndRequester(t *testing.T) {
	rec := &recordingEmitter{}
	p := &Presence{Method: answeringMethod{}, Proofs: NewProofs(nil), Audit: rec}
	secret := []byte("answer-bytes-that-must-not-be-logged")
	s := Subject{UID: 501, Exe: "/usr/bin/tool", Answer: secret}
	if _, err := p.Begin(context.Background(), s, callerkind.Result{Kind: callerkind.Host}, brokerapi.Request{Op: brokerapi.OpSecretDelete, Path: "a/b"}); err != nil {
		t.Fatal(err)
	}
	if len(rec.events) != 1 {
		t.Fatalf("%d events", len(rec.events))
	}
	extra := rec.events[0].Extra
	if extra["answer_kind"] != "authorization" || extra["requester_exe"] != "/usr/bin/tool" {
		t.Fatalf("audit extra = %v", extra)
	}
	for k, v := range extra {
		if s, ok := v.(string); ok && strings.Contains(s, "answer-bytes") {
			t.Fatalf("the answer reached the audit field %s", k)
		}
	}
	for _, b := range secret {
		if b != 0 {
			t.Fatal("the answer was not cleared after use")
		}
	}
}
