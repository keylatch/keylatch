package cli

import (
	"errors"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// verifyBrokerTicket asks the daemon whether raw is a ticket it issued to this
// user, and reports the launcher process the ticket is bound to.
func verifyBrokerTicket(env llmcontext.Lookup, raw string) (llmcontext.Ticket, error) {
	bc, err := dialRawBroker(env)
	if err != nil {
		return llmcontext.Ticket{}, err
	}
	resp, err := bc.Call(brokerapi.Request{Op: brokerapi.OpSessionVerify, Ticket: raw})
	if err != nil {
		return llmcontext.Ticket{}, err
	}
	if !resp.OK || resp.Session == nil {
		return llmcontext.Ticket{}, errors.Join(llmcontext.ErrTicketInvalid, errors.New(resp.Error))
	}
	return llmcontext.Ticket{PID: resp.Session.PID, ProcessStart: resp.Session.Start}, nil
}
