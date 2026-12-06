package brokerd

import (
	"context"
	"errors"

	"github.com/keylatch/keylatch/internal/brokerapi"
)

// errNoFallback means the platform has no second way to answer.
var errNoFallback = errors.New("no other way to answer the presence prompt")

// presenceAnswer is what the client sends with presence.begin. On macOS it is
// nothing: the broker's helper shows the system's dialog itself, from a process
// of its own, so the client holds no authorization that a dialog could be
// attached to. There is no second way to answer, so a retry is refused.
func presenceAnswer(_ context.Context, _ brokerapi.Request, fallback bool) ([]byte, func(), error) {
	if fallback {
		return nil, func() {}, errNoFallback
	}
	return nil, func() {}, nil
}
