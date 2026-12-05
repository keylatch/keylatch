//go:build !darwin && !windows

package brokerd

import (
	"context"
	"errors"

	"github.com/keylatch/keylatch/internal/brokerapi"
)

// errNoFallback means the platform has no second way to answer.
var errNoFallback = errors.New("no other way to answer the presence prompt")

// presenceAnswer returns what the client sends with presence.begin. Linux asks
// polkit from the daemon, so there is nothing to send.
func presenceAnswer(_ context.Context, _ brokerapi.Request, fallback bool) ([]byte, func(), error) {
	if fallback {
		return nil, func() {}, errNoFallback
	}
	return nil, func() {}, nil
}
