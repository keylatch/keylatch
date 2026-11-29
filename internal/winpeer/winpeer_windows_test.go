//go:build windows

package winpeer

import (
	"os"
	"slices"
	"testing"
)

func TestOpenReadsTheTokenGroups(t *testing.T) {
	p, err := Open(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sid, err := p.SID()
	if err != nil || sid == "" {
		t.Fatalf("SID = %q, %v", sid, err)
	}
	// Everyone is enabled in every token.
	if !slices.Contains(p.Groups(), "S"+"-1-1-0") {
		t.Fatalf("groups = %v, want Everyone among them", p.Groups())
	}
}
