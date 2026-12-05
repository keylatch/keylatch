package keys

import (
	"bytes"
	"testing"
)

// The service keys are stable per partition and differ between partitions and
// from the token key.
func TestPurposeKeysAreIndependent(t *testing.T) {
	h := openTest(t, t.TempDir(), testRoot(3))
	svcA, err := h.ServiceKeyFor("1000")
	if err != nil {
		t.Fatal(err)
	}
	svcB, _ := h.ServiceKeyFor("1001")
	tok, _ := h.TokenKeyFor("1000")
	all := map[string][]byte{"service A": svcA, "service B": svcB, "token A": tok}
	for n1, k1 := range all {
		if len(k1) != 32 {
			t.Fatalf("%s has length %d", n1, len(k1))
		}
		for n2, k2 := range all {
			if n1 != n2 && bytes.Equal(k1, k2) {
				t.Fatalf("%s equals %s", n1, n2)
			}
		}
	}
	if again, _ := h.ServiceKeyFor("1000"); !bytes.Equal(again, svcA) {
		t.Fatal("the service key must be stable")
	}
}
