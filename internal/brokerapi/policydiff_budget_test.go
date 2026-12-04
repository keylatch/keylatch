package brokerapi

import (
	"testing"

	"github.com/keylatch/keylatch/internal/policy"
)

func TestBudgetLoosened(t *testing.T) {
	b := func(n int, w string) *policy.RequestBudget { return &policy.RequestBudget{MaxRequests: n, Window: w} }
	for _, tc := range []struct {
		name     string
		old, new *policy.RequestBudget
		want     bool
	}{
		{"no budget before", nil, b(5, "1h"), false},
		{"removed", b(5, "1h"), nil, true},
		{"raised", b(5, "1h"), b(6, "1h"), true},
		{"lowered", b(5, "1h"), b(4, "1h"), false},
		{"window shortened is a higher rate", b(5, "2h"), b(5, "1h"), true},
		{"window lengthened is a lower rate", b(5, "1h"), b(5, "2h"), false},
		{"unreadable window", b(5, "1h"), b(5, "x"), true},
		{"same", b(5, "1h"), b(5, "60m"), false},
		{"longer window, bigger burst, lower rate", b(5, "1h"), b(100, "24h"), true},
		{"shorter window, smaller burst, lower rate", b(100, "24h"), b(5, "24h"), false},
	} {
		if got := budgetLoosened(tc.old, tc.new); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}
