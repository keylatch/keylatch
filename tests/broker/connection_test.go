//go:build broker

package broker_test

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// With the broker installed, a connection is added straight into the broker,
// with the date its credential expires, and listed from it: the command line
// reads the connection's metadata and expiry through the broker's metadata
// verb, and the value never comes back. The connection is removed again so the
// shared install is left as it was.
func TestPlatformsConnectionAddAndListWithTheBroker(t *testing.T) {
	b := brokertest.Setup(t)
	b.RequirePresence(t)
	const (
		connection = "anthropic"
		value      = "sk-brokertest-connection-add-value-0123456789"
		expires    = "2027-06-01T00:00:00Z"
	)
	secret := []string{"ANTHROPIC_API_KEY=" + value}
	add := b.AsUserWithEnv(t, secret, b.Keylatch, "connection", "add", connection, "--non-interactive", "--no-test", "--from-env", "--expires-at", expires)
	if add.Code != 0 {
		t.Fatalf("connection add with the broker exited %d:\n%s", add.Code, strings.ReplaceAll(add.Output(), value, "<value>"))
	}
	t.Cleanup(func() {
		if res := b.AsUser(t, b.Keylatch, "connection", "remove", connection); res.Code != 0 {
			t.Errorf("connection remove exited %d, leaving %s in the shared broker:\n%s", res.Code, connection, res.Output())
		}
	})

	again := b.AsUserWithEnv(t, secret, b.Keylatch, "connection", "add", connection, "--non-interactive", "--no-test", "--from-env")
	if again.Code == 0 || !strings.Contains(strings.ToLower(again.Output()), "exist") {
		t.Fatalf("a second add of the same connection was not refused as existing (exit %d):\n%s", again.Code, strings.ReplaceAll(again.Output(), value, "<value>"))
	}

	for _, args := range [][]string{{"connection", "list"}, {"connection", "list", "--json"}} {
		res := b.AsUser(t, b.Keylatch, args...)
		out := res.Output()
		if res.Code != 0 {
			t.Fatalf("%s exited %d:\n%s", strings.Join(args, " "), res.Code, strings.ReplaceAll(out, value, "<value>"))
		}
		if !strings.Contains(out, connection) {
			t.Fatalf("%s does not list %s:\n%s", strings.Join(args, " "), connection, out)
		}
		if !strings.Contains(out, "2027-06-01") {
			t.Fatalf("%s does not show the expiry:\n%s", strings.Join(args, " "), out)
		}
		if strings.Contains(out, value) {
			t.Fatalf("%s printed the value", strings.Join(args, " "))
		}
	}
}
