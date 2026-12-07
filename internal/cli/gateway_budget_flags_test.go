package cli

import (
	"math"
	"testing"

	"github.com/keylatch/keylatch/internal/policy"
)

func TestDefaultRequestBudgets(t *testing.T) {
	got, err := defaultRequestBudgets(2.5, 100)
	if err != nil {
		t.Fatal(err)
	}
	want := []policy.RequestBudget{{MaxRequests: 3, Window: "1h"}, {MaxRequests: 100, Window: "24h"}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if got, err := defaultRequestBudgets(0, 0); err != nil || len(got) != 0 {
		t.Fatalf("zero means no default: %v, %v", got, err)
	}
	for _, bad := range []float64{-1, math.NaN(), math.Inf(1), math.Inf(-1), 1e12} {
		if _, err := defaultRequestBudgets(bad, 0); err == nil {
			t.Errorf("--budget-per-hour %v must be rejected", bad)
		}
		if _, err := defaultRequestBudgets(0, bad); err == nil {
			t.Errorf("--budget-per-day %v must be rejected", bad)
		}
	}
}
