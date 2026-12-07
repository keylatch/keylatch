//go:build broker

package broker_test

import (
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// TestMain installs the shared broker on first use and uninstalls it after the
// last test; every package file in tests/broker shares it.
func TestMain(m *testing.M) { brokertest.Main(m) }
