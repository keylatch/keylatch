//go:build broker

package broker_test

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// TestPlatformsLifecycle is steps 1, 6 and 7 of the broker-platforms plan: the
// shared real install, the status report, the escape check on the state
// directory. The uninstall runs in TestMain after the last test and fails the
// run in CI when it does not leave the socket and service gone.
func TestPlatformsLifecycle(t *testing.T) {
	b := brokertest.Setup(t)

	var st brokertest.Status
	t.Run("status", func(t *testing.T) {
		st = b.Status(t)
		if st.Daemon.Mode != "broker" {
			t.Fatalf("mode = %q, want broker", st.Daemon.Mode)
		}
		if !st.Daemon.Reachable {
			t.Fatalf("the broker is installed but not reachable: %s", st.Daemon.Error)
		}
		if st.Daemon.Version == "" || st.Daemon.KeyID == "" {
			t.Fatalf("status lacks a version or key id: %+v", st.Daemon)
		}
	})

	t.Run("platform service", func(t *testing.T) { platformsServiceRunning(t, b, st) })

	t.Run("escape: state directory", func(t *testing.T) { b.AssertStateUnreadable(t) })
}

// TestPlatformsAdoptAndGateway is step 2 and the gateway part of step 3: adopt a
// seeded in-user store, then run a gateway mode through the broker. Linux uses
// a harness-only polkit rule for presence; macOS redefines the presence right with the allow rule; Windows skips because its password prompt has no one to answer it on a runner.
func TestPlatformsAdoptAndGateway(t *testing.T) {
	b := brokertest.Setup(t)
	b.RequirePresence(t)
	const value = "sk-brokertest-adopt-value"
	b.SeedUserStore(t, value)
	b.WritePolicy(t, brokertest.SeededConnection, `{"schema_version":2,"connection":"`+brokertest.SeededConnection+`","default":"deny","callers":{"host":{"allow":true,"runtimes":["gateway"]},"human":{"allow":true},"agent":"deny","service":"deny"}}`)
	if res := b.Adopt(t); res.Code != 0 {
		t.Fatalf("broker adopt exited %d:\n%s", res.Code, res.Output())
	}
	res := b.RunMode(t, "gateway", brokertest.SeededConnection, "printenv", brokertest.SeededBaseURLEnv)
	if res.Code != 0 {
		t.Fatalf("gateway run exited %d:\n%s", res.Code, res.Output())
	}
	if strings.TrimSpace(res.Stdout) == "" {
		t.Fatal("the child got no gateway base URL")
	}
	if strings.Contains(res.Output(), value) {
		t.Fatal("the real value reached the child")
	}
}

// TestPlatformsNativePresence checks the unsigned broker's own presence method
// and device root on macOS and Windows, and that installing over a running
// broker keeps its root readable.
func TestPlatformsNativePresence(t *testing.T) {
	platformsNativePresence(t, brokertest.Setup(t))
}
