package gateway

import "time"

// SetBudgetOpenWait changes how long New waits for counters held by another
// gateway; it returns a function that restores the old wait.
func SetBudgetOpenWait(d time.Duration) (restore func()) {
	prev := budgetOpenWait
	budgetOpenWait = d
	return func() { budgetOpenWait = prev }
}
