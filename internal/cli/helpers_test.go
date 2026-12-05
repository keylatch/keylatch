package cli

import (
	"errors"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/spf13/cobra"
)

const caPath = "default/ai/openrouter/api_key"

func caSecret(tag string) string {
	return "kl" + "-test-" + tag + "-" + strings.Repeat("z", 12)
}

// newBrokerCmd is the broker group the tests drive.
func newBrokerCmd() *cobra.Command { return newBrokerTreeCmd() }

// scriptedBroker is the daemon as the CLI sees it: it records the requests and
// answers from a script.
type scriptedBroker struct {
	requests []brokerapi.Request
	answer   func(brokerapi.Request) brokerapi.Response
	refuse   bool
}

func (b *scriptedBroker) Call(req brokerapi.Request) (brokerapi.Response, error) {
	b.requests = append(b.requests, req)
	if req.Op == brokerapi.OpPresenceBegin {
		if b.refuse {
			return brokerapi.Response{Code: brokerapi.CodePresenceRequired, Error: "not approved"}, nil
		}
		return brokerapi.Response{OK: true, Proof: &brokerapi.Proof{ID: strings.Repeat("cd", 32), Digest: req.Target.Digest(), Method: "test"}}, nil
	}
	return b.answer(req), nil
}

func exitOf(err error) int {
	var rep *reportedError
	if errors.As(err, &rep) {
		return rep.code
	}
	return 0
}

// rootWithGatewayInit is the root with the gateway init step also reachable as
// a command, for the tests of that step alone: `gateway up` runs it and then
// starts the gateway, which a test cannot wait on.
func rootWithGatewayInit() *cobra.Command {
	root := NewRootCommand()
	for _, c := range root.Commands() {
		if c.Name() == "gateway" {
			c.AddCommand(newGatewayInitCmd())
		}
	}
	return root
}
