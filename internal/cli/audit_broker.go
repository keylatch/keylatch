package cli

// audit_broker.go reads the audit log through the system broker, which holds
// the log and its keys: a broker user has no local audit log of their own.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

// errAuditBusy is the broker's refusal of a read made too often.
var errAuditBusy = withExitCode(exitcode.OperationFailed, errors.New("audit: "+brokerapi.AuditBusy))

// brokerFollowInterval is how often tail -f asks the broker for new events.
var brokerFollowInterval = time.Second

// brokerAuditEvents returns the caller's last limit events at or after since
// (any time when zero), oldest first. The second result says the broker cut
// the answer to fit one message, leaving out the oldest events.
func brokerAuditEvents(limit int, since time.Time) ([]audit.Event, bool, error) {
	c, err := brokerClient(llmcontext.DefaultLookup)
	if err != nil {
		return nil, false, err
	}
	req := brokerapi.Request{Op: brokerapi.OpAuditEvents, Limit: min(max(limit, 1), brokerapi.MaxAuditEvents)}
	if !since.IsZero() {
		req.Since = &since
	}
	resp, err := c.Call(req)
	if err != nil {
		return nil, false, withExitCodeOperation("audit", err)
	}
	if !resp.OK {
		if resp.Code == brokerapi.CodeUnavailable && resp.Error == brokerapi.AuditBusy {
			return nil, false, errAuditBusy
		}
		return nil, false, brokerFailure("audit", resp)
	}
	return resp.Events, resp.EventsTruncated, nil
}

// brokerAuditVerify asks the broker to check its audit chain, which covers the
// chain and not the event bodies.
func brokerAuditVerify() (*brokerapi.AuditVerify, error) {
	c, err := brokerClient(llmcontext.DefaultLookup)
	if err != nil {
		return nil, err
	}
	resp, err := c.Call(brokerapi.Request{Op: brokerapi.OpAuditVerify})
	if err != nil {
		return nil, withExitCodeOperation("audit verify", err)
	}
	if !resp.OK || resp.AuditVerify == nil {
		return nil, brokerFailure("audit verify", resp)
	}
	return resp.AuditVerify, nil
}

// runBrokerVerify is audit verify for a user of the system broker.
func runBrokerVerify(c *cobra.Command) error {
	if c.Flags().Changed("anchor") {
		return NewUsageError("audit verify --anchor is not available with the system broker: the broker holds the audit log and a user cannot check an anchor against it")
	}
	v, err := brokerAuditVerify()
	if err != nil {
		return err
	}
	var failure error
	if !v.OK {
		failure = fmt.Errorf("audit chain integrity failure at line %d: %s", v.FirstBadLine, v.Reason)
	}
	if asJSON, _ := c.Flags().GetBool("json"); asJSON {
		result := map[string]any{"chain_ok": v.OK}
		if !v.OK {
			result["first_bad_line"], result["reason"] = v.FirstBadLine, v.Reason
		}
		_ = json.NewEncoder(c.OutOrStdout()).Encode(result)
	} else if v.OK {
		fmt.Fprintln(c.OutOrStdout(), "audit chain verified")
	}
	return failure
}

func warnTruncated(w io.Writer, truncated bool) {
	if truncated {
		fmt.Fprintln(w, "audit: the broker's answer was cut to fit one message; the oldest matching events are left out")
	}
}

func printAuditEvent(w io.Writer, e audit.Event, asJSON bool) {
	if asJSON {
		b, _ := json.Marshal(e)
		fmt.Fprintln(w, string(b))
		return
	}
	fmt.Fprintln(w, prettyEvent(e))
}

// followBrokerAudit prints events the broker records from now on until ctx is
// done. Each poll asks from the time of the last event seen, which the broker
// returns again, so events at that time are remembered and not printed twice.
func followBrokerAudit(ctx context.Context, w io.Writer, asJSON bool) error {
	last, _, err := brokerAuditEvents(1, time.Time{})
	if err != nil {
		return err
	}
	var at time.Time
	var seen []string
	remember := func(e audit.Event) {
		key, _ := json.Marshal(e)
		if !e.Timestamp.Equal(at) {
			at, seen = e.Timestamp, nil
		}
		seen = append(seen, string(key))
	}
	for _, e := range last {
		remember(e)
	}
	tick := time.NewTicker(brokerFollowInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		events, _, err := brokerAuditEvents(brokerapi.MaxAuditEvents, at)
		if errors.Is(err, errAuditBusy) {
			continue
		}
		if err != nil {
			return err
		}
		for _, e := range events {
			key, _ := json.Marshal(e)
			if e.Timestamp.Before(at) || (e.Timestamp.Equal(at) && slices.Contains(seen, string(key))) {
				continue
			}
			printAuditEvent(w, e, asJSON)
			remember(e)
		}
	}
}
