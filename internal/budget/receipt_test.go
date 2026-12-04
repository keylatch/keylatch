package budget

import "testing"

func TestHashActorProperties(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	h := HashActor(key, "actor")
	if h != HashActor(key, "actor") {
		t.Error("HashActor must be deterministic")
	}
	if len(h) != 32 {
		t.Errorf("HashActor length = %d, want 32 hex chars", len(h))
	}
	if HashActor(key, "other") == h {
		t.Error("different actors must hash differently")
	}
	derived := DeriveActorHashKey(key)
	if len(derived) != 32 {
		t.Errorf("DeriveActorHashKey length = %d, want 32", len(derived))
	}
	if HashActor(derived, "actor") == h {
		t.Error("a derived key must not hash like the raw key")
	}
}
