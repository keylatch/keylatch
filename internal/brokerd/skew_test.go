//go:build unix

package brokerd

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/version"
)

func TestBrokerAnswersVersionSkewInBothDirections(t *testing.T) {
	old := version.Version
	version.Version = "0.2.0"
	t.Cleanup(func() { version.Version = old })

	h := newHarness(t, nil)
	uid := uint32(os.Getuid()) //nolint:gosec // G115: uid is non-negative
	p, err := h.srv.partition(context.Background(), uid)
	require.NoError(t, err)
	send := func(clientVersion string, proto int) control.Response {
		return controlRequest(t, p, peerAs(uid, ""), control.Request{Op: "broker.status", Proto: proto, ClientVersion: clientVersion})
	}

	older := send("0.1.9", brokerapi.ProtocolVersion)
	assert.Equal(t, control.CodeVersionSkew, older.Code)
	assert.Contains(t, older.Error, "the system broker is 0.2.0 and this CLI is 0.1.9: upgrade the CLI")
	assert.Equal(t, "0.2.0", older.Skew.ServerVersion)
	assert.Equal(t, "0.1.9", older.Skew.ClientVersion)

	newer := send("0.3.0", brokerapi.ProtocolVersion)
	assert.Equal(t, control.CodeVersionSkew, newer.Code)
	assert.Contains(t, newer.Error, "the system broker is 0.2.0 and this CLI is 0.3.0: upgrade the broker with")

	unversioned := send("", 0)
	assert.Equal(t, control.CodeVersionSkew, unversioned.Code)
	assert.Contains(t, unversioned.Error, "this CLI is older and does not report its version")

	same := send("0.2.5", brokerapi.ProtocolVersion)
	assert.NotEqual(t, control.CodeVersionSkew, same.Code)
}
