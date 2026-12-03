//go:build !keylatch_ci_upstream

package brokerd

// testEgressOverride is nil in every build but the broker CI's.
func testEgressOverride() *testEgress { return nil }
