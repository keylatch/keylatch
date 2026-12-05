//go:build broker && linux

package broker_test

import (
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

func platformsNativePresence(t *testing.T, _ *brokertest.Broker) {
	t.Skip("Linux asks polkit for presence and seals the root with systemd-creds; TestPlatformsAdoptAndGateway covers the presence path there")
}
