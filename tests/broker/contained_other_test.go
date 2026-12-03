//go:build broker && (darwin || windows)

package broker_test

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// TestPlatformsContainedIsRefusedWithoutAHelper checks that the broker says it
// has no contained runtime here instead of starting a sandbox as its own
// account, which would hold more than the user does.
func TestPlatformsContainedIsRefusedWithoutAHelper(t *testing.T) {
	b := brokertest.Setup(t)
	res := b.RunContained(t, b.UserDir(t), nil, brokertest.SeededConnection, "true")
	if res.Code == 0 {
		t.Fatalf("a contained run through the broker succeeded:\n%s", res.Output())
	}
	if !strings.Contains(res.Output(), "no sandbox launcher") {
		t.Fatalf("the refusal does not say why:\n%s", res.Output())
	}
}
