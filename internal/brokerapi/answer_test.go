package brokerapi

import (
	"bytes"
	"testing"
)

func TestAnswerRidesOnlyOnPresenceBegin(t *testing.T) {
	target := &Request{Op: OpSecretDelete, Path: "providers/x"}
	begin := Request{Op: OpPresenceBegin, Target: target, Answer: []byte{1, 2, 3}}
	if err := begin.Validate(); err != nil {
		t.Fatalf("presence.begin with an answer: %v", err)
	}
	if err := (Request{Op: OpSecretDelete, Path: "providers/x", Answer: []byte{1}}).Validate(); err == nil {
		t.Fatal("an answer on another operation was accepted")
	}
	begin.Answer = bytes.Repeat([]byte{1}, MaxAnswer+1)
	if err := begin.Validate(); err == nil {
		t.Fatal("an oversized answer was accepted")
	}
}

func TestAnswerIsNotPartOfTheDigest(t *testing.T) {
	a := Request{Op: OpSecretDelete, Path: "providers/x"}
	b := a
	b.Answer = []byte("secret")
	if a.Digest() != b.Digest() {
		t.Fatal("the answer changed the request digest")
	}
}
