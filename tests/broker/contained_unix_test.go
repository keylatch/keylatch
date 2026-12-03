//go:build broker && (linux || darwin)

package broker_test

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// containedFixture adopts the seeded connection with a policy that lets a host
// caller run it contained, and returns a project in the user's home with the
// probe in it.
func containedFixture(t *testing.T, b *brokertest.Broker) (project, probe, value string) {
	t.Helper()
	b.RequirePresence(t)
	value = containedKey(t)
	b.SeedUserStore(t, value)
	b.WritePolicy(t, brokertest.SeededConnection, `{"schema_version":2,"connection":"`+brokertest.SeededConnection+`","default":"deny","callers":{"host":{"allow":true,"runtimes":["contained"],"approval":"auto"},"human":{"allow":true},"agent":"deny","service":"deny"}}`)
	if res := b.Adopt(t); res.Code != 0 {
		t.Fatalf("broker adopt exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}
	project = b.ProjectDir(t)
	return project, b.BuildProbe(t, project), value
}
