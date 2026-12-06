package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

func brokerEvent(at time.Time, action audit.Action, reason string) audit.Event {
	return audit.Event{Timestamp: at, Action: action, Outcome: audit.OutcomeOK, Backend: "broker", Extra: map[string]any{"uid": float64(1000), "reason": reason}}
}

// auditBrokerFixture is a broker with these events for the user, and no local
// audit log.
func auditBrokerFixture(t *testing.T, events ...audit.Event) *scriptedBroker {
	t.Helper()
	_, b := brokerStoreFixture(t)
	noLocalAuditLog(t)
	b.answer = func(req brokerapi.Request) brokerapi.Response {
		switch req.Op {
		case brokerapi.OpAuditEvents:
			var out []audit.Event
			for _, e := range events {
				if req.Since == nil || !e.Timestamp.Before(*req.Since) {
					out = append(out, e)
				}
			}
			if req.Limit > 0 && len(out) > req.Limit {
				out = out[len(out)-req.Limit:]
			}
			return brokerapi.Response{OK: true, Events: out}
		case brokerapi.OpAuditVerify:
			return brokerapi.Response{OK: true, AuditVerify: &brokerapi.AuditVerify{OK: true}}
		}
		return brokerapi.Response{OK: true}
	}
	return b
}

func auditRun(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	return ccRun(t, "", append([]string{"audit"}, args...)...)
}

func TestBrokerModeAuditTailPrintsTheBrokersEvents(t *testing.T) {
	base := time.Unix(1_800_000_000, 0).UTC()
	b := auditBrokerFixture(t, brokerEvent(base, audit.ActionSet, "first"), brokerEvent(base.Add(time.Second), audit.ActionConnect, "second"))

	out, errOut, err := auditRun(t, "tail", "-n", "50", "--json")
	require.NoError(t, err, errOut)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	require.Len(t, lines, 2)
	var e audit.Event
	require.NoError(t, json.Unmarshal([]byte(lines[1]), &e))
	assert.Equal(t, audit.ActionConnect, e.Action)
	assert.Equal(t, "second", e.Extra["reason"])
	require.Len(t, b.requests, 1)
	assert.Equal(t, brokerapi.OpAuditEvents, b.requests[0].Op)
	assert.Equal(t, 50, b.requests[0].Limit)
	assert.Nil(t, b.requests[0].Since)

	out, _, err = auditRun(t, "tail")
	require.NoError(t, err)
	assert.Contains(t, out, "TIMESTAMP")
	assert.Contains(t, out, "connect")
}

func TestBrokerModeAuditTailSinceAndFilters(t *testing.T) {
	now := time.Now().UTC()
	denied := brokerEvent(now.Add(-time.Minute), audit.ActionSecurityBlock, "x")
	denied.Outcome = audit.OutcomeDenied
	b := auditBrokerFixture(t, brokerEvent(now.Add(-48*time.Hour), audit.ActionSet, "old"), brokerEvent(now.Add(-time.Hour), audit.ActionSet, "recent"), denied)

	out, _, err := auditRun(t, "tail", "--since", "24h", "--json")
	require.NoError(t, err)
	assert.Equal(t, 2, strings.Count(out, "\n"))
	assert.NotContains(t, out, "old")
	require.NotNil(t, b.requests[0].Since)
	assert.WithinDuration(t, now.Add(-24*time.Hour), *b.requests[0].Since, time.Minute)
	assert.Equal(t, brokerapi.MaxAuditEvents, b.requests[0].Limit)

	out, _, err = auditRun(t, "tail", "--outcome", "denied", "--json")
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(out, "\n"))
}

func TestBrokerModeAuditTailFollowPrintsEachEventOnce(t *testing.T) {
	prev := brokerFollowInterval
	brokerFollowInterval = 5 * time.Millisecond
	t.Cleanup(func() { brokerFollowInterval = prev })
	base := time.Unix(1_800_000_000, 0).UTC()
	first := brokerEvent(base, audit.ActionSet, "seen before")
	sameTime := brokerEvent(base, audit.ActionConnect, "same instant")
	next := brokerEvent(base.Add(time.Second), audit.ActionSet, "new")

	var mu sync.Mutex
	events := []audit.Event{first}
	var sinces []*time.Time
	b := &scriptedBroker{}
	b.answer = func(req brokerapi.Request) brokerapi.Response {
		mu.Lock()
		defer mu.Unlock()
		sinces = append(sinces, req.Since)
		var out []audit.Event
		for _, e := range events {
			if req.Since == nil || !e.Timestamp.Before(*req.Since) {
				out = append(out, e)
			}
		}
		return brokerapi.Response{OK: true, Events: out}
	}
	prevDial := dialBroker
	dialBroker = func(llmcontext.Lookup) (brokerCaller, error) { return b, nil }
	prevInst := brokerInstalled
	brokerInstalled = func(llmcontext.Lookup) bool { return true }
	t.Cleanup(func() { dialBroker, brokerInstalled = prevDial, prevInst })

	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- followBrokerAudit(ctx, &lockedWriter{w: &out, mu: &mu}, true) }()
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	events = append(events, sameTime, next)
	mu.Unlock()
	time.Sleep(60 * time.Millisecond)
	cancel()
	require.NoError(t, <-done)

	mu.Lock()
	defer mu.Unlock()
	got := out.String()
	assert.NotContains(t, got, "seen before", "follow shows what is new")
	assert.Equal(t, 1, strings.Count(got, "same instant"))
	assert.Equal(t, 1, strings.Count(got, `"new"`), "polled many times, printed once")
	require.NotNil(t, sinces[len(sinces)-1])
	assert.True(t, sinces[len(sinces)-1].Equal(next.Timestamp), "polls ask from the last event's time")
}

type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestBrokerModeAuditVerifyPrintsWhatInUserModePrints(t *testing.T) {
	b := auditBrokerFixture(t)
	out, _, err := auditRun(t, "verify")
	require.NoError(t, err)
	assert.Equal(t, "audit chain verified\n", out)
	assert.Equal(t, brokerapi.OpAuditVerify, b.requests[0].Op)

	out, _, err = auditRun(t, "verify", "--json")
	require.NoError(t, err)
	assert.JSONEq(t, `{"chain_ok":true}`, out)

	b.answer = func(brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{OK: true, AuditVerify: &brokerapi.AuditVerify{FirstBadLine: 5, Reason: brokerapi.AuditChainBroken}}
	}
	_, _, err = auditRun(t, "verify")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "line 5: "+brokerapi.AuditChainBroken)

	anchor := filepath.Join(t.TempDir(), "anchor.json")
	require.NoError(t, os.WriteFile(anchor, []byte(`{}`), 0o600))
	_, _, err = auditRun(t, "verify", "--anchor", anchor)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "system broker")
}

func TestBrokerModeAuditFollowKeepsGoingWhenTheBrokerIsBusy(t *testing.T) {
	prev := brokerFollowInterval
	brokerFollowInterval = 5 * time.Millisecond
	t.Cleanup(func() { brokerFollowInterval = prev })
	base := time.Unix(1_800_000_000, 0).UTC()
	var mu sync.Mutex
	polls, busy := 0, 3
	b := auditBrokerFixture(t)
	b.answer = func(req brokerapi.Request) brokerapi.Response {
		mu.Lock()
		defer mu.Unlock()
		polls++
		switch {
		case polls == 1:
			return brokerapi.Response{OK: true}
		case busy > 0:
			busy--
			return brokerapi.Response{Code: brokerapi.CodeUnavailable, Error: brokerapi.AuditBusy}
		}
		return brokerapi.Response{OK: true, Events: []audit.Event{brokerEvent(base, audit.ActionSet, "after busy")}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	lw := &lockedWriter{w: &out, mu: &mu}
	done := make(chan error, 1)
	go func() { done <- followBrokerAudit(ctx, lw, true) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	require.NoError(t, <-done, "busy answers do not end the follower")
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 1, strings.Count(out.String(), "after busy"))
}

func TestBrokerModeAuditRefusesAnAgentSession(t *testing.T) {
	b := auditBrokerFixture(t)
	b.answer = func(brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{Code: brokerapi.CodeRefused, ExitCode: 4, Error: "an agent session cannot read the audit log"}
	}
	for _, args := range [][]string{{"tail"}, {"verify"}} {
		_, _, err := auditRun(t, args...)
		var cliErr *CLIError
		require.ErrorAs(t, err, &cliErr, args)
		assert.Equal(t, "SecurityBlock", cliErr.Class)
		assert.Contains(t, err.Error(), "cannot read the audit log")
	}
}

func TestBrokerModeAuditExportWritesTheCallersEvents(t *testing.T) {
	base := time.Unix(1_800_000_000, 0).UTC()
	b := auditBrokerFixture(t, brokerEvent(base, audit.ActionSet, "one"), brokerEvent(base.Add(time.Hour), audit.ActionSet, "two"), brokerEvent(base.Add(2*time.Hour), audit.ActionSet, "three"))

	out, errOut, err := auditRun(t, "export", "--until", base.Add(90*time.Minute).Format(time.RFC3339))
	require.NoError(t, err, errOut)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	require.Len(t, lines, 2)
	var line audit.ExportedEvent
	require.NoError(t, json.Unmarshal([]byte(lines[1]), &line))
	assert.Equal(t, "two", line.Event.Extra["reason"])
	assert.Equal(t, brokerapi.OpAuditEvents, b.requests[0].Op)

	file := filepath.Join(t.TempDir(), "out.jsonl")
	_, _, err = auditRun(t, "export", "--output", file, "--since", base.Add(time.Hour).Format(time.RFC3339))
	require.NoError(t, err)
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.Equal(t, 2, strings.Count(string(data), "\n"))
}

func TestBrokerModeAuditExportRefusesPrune(t *testing.T) {
	b := auditBrokerFixture(t, brokerEvent(time.Now(), audit.ActionSet, "one"))
	out, _, err := auditRun(t, "export", "--prune")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "prunes its own audit log")
	assert.Empty(t, out, "nothing is exported when the prune is refused")
	assert.Empty(t, b.requests)
}

func TestBrokerModeAuditReadsSurfaceBrokerFailures(t *testing.T) {
	b := auditBrokerFixture(t)
	b.answer = func(brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{Code: brokerapi.CodeUnavailable, Error: "the audit log cannot be read"}
	}
	for _, args := range [][]string{{"tail"}, {"verify"}, {"export"}} {
		_, _, err := auditRun(t, args...)
		require.Error(t, err, args)
		assert.Contains(t, err.Error(), "cannot be read")
	}
}

// Without the broker, audit tail still reads this user's own log.
func TestInUserAuditTailIsUnchanged(t *testing.T) {
	prev := brokerInstalled
	brokerInstalled = func(llmcontext.Lookup) bool { return false }
	t.Cleanup(func() { brokerInstalled = prev })
	noLocalAuditLog(t)
	_, _, err := auditRun(t, "tail", "-n", "5")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "load keys")
}
