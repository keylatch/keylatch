//go:build broker && darwin

package broker_test

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// platformsNativePresence checks the unsigned macOS broker: presence through
// Authorization Services with the root helper, the file-sealed device root, and
// an install over the running broker (an upgrade) that leaves the root
// readable.
func platformsNativePresence(t *testing.T, b *brokertest.Broker) {
	before := b.Status(t)
	// CI builds the broker with -tags keylatch_ci_presence, which marks the name.
	if !strings.HasPrefix(before.Daemon.Presence, "authorization-services") {
		t.Fatalf("presence = %q, want authorization-services", before.Daemon.Presence)
	}

	right := b.Privileged(t, "security", "authorizationdb", "read", "dev.keylatch.presence")
	if right.Code != 0 || !strings.Contains(right.Stdout, "session-owner") {
		t.Fatalf("the presence right is not defined with the session-owner rule (exit %d):\n%s", right.Code, right.Output())
	}
	if res := b.Privileged(t, "launchctl", "print", "system/dev.keylatch.authz"); res.Code != 0 {
		t.Fatalf("the presence helper's job is not loaded:\n%s", res.Output())
	}

	const root = "/var/db/keylatch/keys/root.key"
	if res := b.Privileged(t, "stat", "-f", "%Lp %Su", root); res.Code != 0 || strings.TrimSpace(res.Stdout) != "400 _keylatch" {
		t.Fatalf("the device root file is %q (exit %d), want mode 400 owned by _keylatch", strings.TrimSpace(res.Stdout), res.Code)
	}

	if res := b.Privileged(t, "/usr/local/bin/keylatch", "broker", "install"); res.Code != 0 {
		t.Fatalf("installing over the running broker exited %d:\n%s", res.Code, res.Output())
	}
	after := b.Status(t)
	if !after.Daemon.Reachable || after.Daemon.KeyID != before.Daemon.KeyID {
		t.Fatalf("after the upgrade the broker is reachable=%v with key %q, want key %q", after.Daemon.Reachable, after.Daemon.KeyID, before.Daemon.KeyID)
	}
}
