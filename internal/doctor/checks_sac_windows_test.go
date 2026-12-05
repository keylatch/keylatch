//go:build windows

package doctor

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestSmartAppControlRowByState(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state uint64
		found bool
		warn  bool
		want  string
	}{
		{"missing", 0, false, false, "is off"},
		{"off", 0, true, false, "is off"},
		{"enforce", 1, true, true, "cannot run on this machine"},
		{"evaluation", 2, true, true, "evaluation"},
		{"unknown", 9, true, true, "unknown state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := smartAppControlRow(func() (uint64, bool, error) { return tc.state, tc.found, nil })
			if st.Warn != tc.warn || !st.OK || !strings.Contains(st.Detail, tc.want) {
				t.Fatalf("got %+v", st)
			}
			if strings.Contains(strings.ToLower(st.Fix), "turn smart app control off") || strings.Contains(strings.ToLower(st.Fix), "disable") {
				t.Fatalf("the fix advises turning Smart App Control off: %q", st.Fix)
			}
		})
	}
}

// TestSmartAppControlReadsTheRegistry seeds the policy value under the current
// user's hive and reads it back through the same reader the check uses.
func TestSmartAppControlReadsTheRegistry(t *testing.T) {
	path := `Software\KeylatchDoctorTest\` + strings.ReplaceAll(t.Name(), "/", "_")
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
	if err != nil {
		t.Skipf("The registry cannot be written from this session: %v", err)
	}
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, path)
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\KeylatchDoctorTest`)
	})
	if err := k.SetDWordValue(sacValue, 1); err != nil {
		t.Fatal(err)
	}
	_ = k.Close()
	st := smartAppControlRow(registrySAC(registry.CURRENT_USER, path))
	if !st.Warn || !strings.Contains(st.Detail, "is on") {
		t.Fatalf("a seeded enforce value was not reported: %+v", st)
	}
	if st := smartAppControlRow(registrySAC(registry.CURRENT_USER, path+`\missing`)); st.Warn {
		t.Fatalf("a missing key warned: %+v", st)
	}
}
