package brokerd

import (
	"context"
	"errors"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/presence"
)

// errNoFallback means the platform has no second way to answer.
var errNoFallback = errors.New("no other way to answer the presence prompt")

// presenceAnswer creates the authorization the dialog will belong to: a fresh
// one for every request, which the broker's helper evaluates. The dialog is
// shown by the system in this process's login session. release destroys the
// authorization once the broker has answered.
func presenceAnswer(_ context.Context, _ brokerapi.Request, fallback bool) ([]byte, func(), error) {
	if fallback {
		return nil, func() {}, errNoFallback
	}
	a, err := presence.NewAuthorization()
	if err != nil {
		return nil, func() {}, err
	}
	return append([]byte(nil), a.Form()...), a.Free, nil
}
