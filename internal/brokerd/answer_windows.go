package brokerd

import (
	"context"
	"errors"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/presence"
)

// errNoFallback means there is no other way to answer.
var errNoFallback = errors.New("no other way to answer the presence prompt")

// presenceAnswer is what the client sends with presence.begin. The password
// prompt is not the client's: when the account has no Windows Hello key the
// broker shows it itself, on the secure desktop, and the request carries no
// answer. With Windows Hello set up the client asks for the Hello gesture, which
// the broker accepts when an administrator enrolled the account's key and
// requires once one is; with no key enrolled it says so, and fallback asks again
// with nothing to send.
func presenceAnswer(ctx context.Context, req brokerapi.Request, fallback bool) ([]byte, func(), error) {
	hello := presence.HelloAvailable(ctx)
	if fallback {
		if !hello {
			return nil, func() {}, errNoFallback
		}
		return nil, func() {}, nil
	}
	if !hello {
		return nil, func() {}, nil
	}
	action, _ := req.Describe()
	answer, err := presence.HelloAnswer(ctx, action, req.Digest())
	switch {
	case err == nil:
		return answer, func() {}, nil
	case errors.Is(err, presence.ErrHelloDeclined):
		return nil, func() {}, err
	}
	// Hello could not be used: the broker asks for the password instead.
	return nil, func() {}, nil
}
