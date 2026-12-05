package keys

import (
	"regexp"
	"strings"
	"testing"
)

func TestCNGKeyAccessListLetsAdministratorsDeleteAndNothingMore(t *testing.T) {
	const svc = "S-1-5-80-1-2-3-4-5"
	sddl := CNGKeySDDL(svc)
	aces := regexp.MustCompile(`\(([^)]*)\)`).FindAllStringSubmatch(sddl, -1)
	rights := map[string]string{}
	for _, a := range aces {
		f := strings.Split(a[1], ";")
		if len(f) != 6 || f[0] != "A" {
			t.Fatalf("unexpected entry %q in %s", a[1], sddl)
		}
		rights[f[5]] = f[2]
	}
	if len(rights) != 3 || rights["SY"] != "GA" || rights[svc] != "GA" {
		t.Fatalf("SYSTEM and the service keep full control, and nobody else is named: %s", sddl)
	}
	if rights["BA"] != "SD" {
		t.Fatalf("Administrators hold %q, want the delete right only (SD): %s", rights["BA"], sddl)
	}
	if !strings.HasPrefix(sddl, "D:") || strings.Contains(sddl, "S:") {
		t.Fatalf("a discretionary list only: %s", sddl)
	}
}
