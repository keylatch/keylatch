package cli

// audit_broker.go reads the audit log through the system broker, which holds
// the log and its keys: a broker user has no local audit log of their own.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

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
		return nil, false, brokerFailure("audit", resp)
	}
	return resp.Events, resp.EventsTruncated, nil
}

// brokerAuditVerify asks the broker to check its audit chain.
func brokerAuditVerify() (audit.ChainReport, error) {
	c, err := brokerClient(llmcontext.DefaultLookup)
	if err != nil {
		return audit.ChainReport{}, err
	}
	resp, err := c.Call(brokerapi.Request{Op: brokerapi.OpAuditVerify})
	if err != nil {
		return audit.ChainReport{}, withExitCodeOperation("audit verify", err)
	}
	if !resp.OK || resp.AuditVerify == nil {
		return audit.ChainReport{}, brokerFailure("audit verify", resp)
	}
	v := resp.AuditVerify
	return audit.ChainReport{TotalLines: v.TotalLines, Verified: v.Verified, FirstBadLine: v.FirstBadLine, FirstBadReason: v.Reason}, nil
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
