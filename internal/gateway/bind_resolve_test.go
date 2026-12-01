package gateway

import (
	"slices"
	"testing"
)

func TestAllowSourcesFromEnv(t *testing.T) {
	lookup := func(v string) func(string) string {
		return func(k string) string {
			if k == EnvAllowSourceKey {
				return v
			}
			return ""
		}
	}
	if got := AllowSourcesFromEnv(lookup("")); got != nil {
		t.Fatalf("unset: got %v, want none", got)
	}
	want := []string{"10.0.2.0/24", "fd00::/64"}
	if got := AllowSourcesFromEnv(lookup(" 10.0.2.0/24, ,fd00::/64,")); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
