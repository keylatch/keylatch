package brokerd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// auditHarness is a broker writing to a real audit log, so events are stamped,
// filtered, sealed and read back the way the daemon does it.
type auditHarness struct {
	*harness
	log  *audit.Logger
	path string
}

func newAuditHarness(t *testing.T) *auditHarness {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "audit")
	require.NoError(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "audit.log")
	seed, dek := make([]byte, 32), make([]byte, 32)
	seed[0], dek[0] = 1, 2
	l, err := audit.Open(path, seed, dek)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	h := newHarness(t, func(c *Config) {
		c.Audit = audit.AsEmitter(l)
		c.AuditScan = func(since time.Time) ([]audit.Event, error) { return l.Scan(audit.SinceOpts{Since: since}) }
		c.AuditVerify = func() (audit.ChainReport, error) { return l.Verify(seed) }
	})
	return &auditHarness{harness: h, log: l, path: path}
}

// record writes an event for uid through the partition's emitter.
func (h *auditHarness) record(t *testing.T, uid uint32, at time.Time, reason string) {
	t.Helper()
	p, err := h.srv.partition(context.Background(), uid)
	require.NoError(t, err)
	require.NoError(t, p.audit.Emit(context.Background(), audit.Event{
		Timestamp: at, Action: audit.ActionSet, Outcome: audit.OutcomeOK, Extra: map[string]any{"reason": reason},
	}))
}

func (h *auditHarness) events(t *testing.T, uid uint32, req brokerapi.Request) brokerapi.Response {
	t.Helper()
	req.Op = brokerapi.OpAuditEvents
	*h.now = h.now.Add(time.Second) // stay under the per-user rate
	resp := h.send(t, uid, req)
	require.True(t, resp.OK, resp.Error)
	return resp
}

func reasons(es []audit.Event) []string {
	var out []string
	for _, e := range es {
		out = append(out, fmt.Sprint(e.Extra["reason"]))
	}
	return out
}

func TestAuditEventsReturnOnlyTheCallersOwn(t *testing.T) {
	h := newAuditHarness(t)
	base := time.Unix(1_800_000_000, 0)
	h.record(t, 1000, base, "a1")
	h.record(t, 2000, base.Add(time.Second), "b1")
	h.record(t, 1000, base.Add(2*time.Second), "a2")

	assert.Equal(t, []string{"a1", "a2"}, reasons(h.events(t, 1000, brokerapi.Request{}).Events))
	assert.Equal(t, []string{"b1"}, reasons(h.events(t, 2000, brokerapi.Request{}).Events))
	assert.Empty(t, h.events(t, 3000, brokerapi.Request{}).Events)
}

func TestWhatTheBrokerWritesForAUserCarriesTheirUID(t *testing.T) {
	h := newAuditHarness(t)
	resp := h.send(t, 1000, h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "default/ai/demo/api_key", Value: []byte("v")}))
	require.True(t, resp.OK, resp.Error)
	h.send(t, 2000, brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "default/ai/demo/api_key", Value: []byte("v")}) // refused: no proof

	mine := h.events(t, 1000, brokerapi.Request{}).Events
	require.NotEmpty(t, mine)
	var sawSet, sawPresence bool
	for _, e := range mine {
		assert.EqualValues(t, 1000, e.Extra["uid"], e.Action)
		sawSet = sawSet || e.Action == audit.ActionSet
		sawPresence = sawPresence || e.Action == audit.ActionPresenceDecision
	}
	assert.True(t, sawSet, "the change is in the user's events")
	assert.True(t, sawPresence, "the presence decision is in the user's events")
	for _, e := range h.events(t, 2000, brokerapi.Request{}).Events {
		assert.EqualValues(t, 2000, e.Extra["uid"])
		assert.NotEqual(t, audit.ActionSet, e.Action)
	}
}

func TestDaemonLevelAndUnattributedEventsAreReturnedToNobody(t *testing.T) {
	h := newAuditHarness(t)
	ctx := context.Background()
	// The daemon's own event, and one written before events carried a uid.
	require.NoError(t, h.srv.cfg.Audit.Emit(ctx, audit.Event{Action: audit.ActionKEKRotate, Outcome: audit.OutcomeOK, Extra: map[string]any{"caller_kind": "host"}}))
	require.NoError(t, h.srv.cfg.Audit.Emit(ctx, audit.Event{Action: audit.ActionSet, Outcome: audit.OutcomeOK, Extra: map[string]any{"reason": "old"}}))
	h.record(t, 1000, time.Now(), "mine")

	for _, uid := range []uint32{0, 1000, 2000} {
		for _, e := range h.events(t, uid, brokerapi.Request{}).Events {
			assert.Equal(t, uint32(1000), uint32(e.Extra["uid"].(float64)))
			assert.NotEqual(t, "old", e.Extra["reason"])
		}
	}
	assert.Equal(t, []string{"mine"}, reasons(h.events(t, 1000, brokerapi.Request{}).Events))
	assert.Empty(t, h.events(t, 0, brokerapi.Request{}).Events)
}

func TestAClientCannotAskForAnotherUsersEvents(t *testing.T) {
	h := newAuditHarness(t)
	h.record(t, 2000, time.Now(), "victim")
	h.record(t, 1000, time.Now(), "mine")

	_, err := brokerapi.Decode([]byte(`{"op":"audit.events","uid":2000}`))
	require.Error(t, err, "the wire request has no field for a uid")
	_, err = brokerapi.Decode([]byte(`{"op":"audit.events","extra":{"uid":2000}}`))
	require.Error(t, err)

	since := time.Unix(0, 0)
	got := h.events(t, 1000, brokerapi.Request{
		Path: "2000", Value: []byte("2000"), Signals: []string{"uid=2000"}, Ticket: "2000", Since: &since, Limit: 1000,
		Session: &brokerapi.SessionRequest{ID: "2000-2000-2000"}, Base: "2000", OldAuditHead: "2000",
	})
	assert.Equal(t, []string{"mine"}, reasons(got.Events))
}

func TestAuditEventsLimitAndSince(t *testing.T) {
	h := newAuditHarness(t)
	base := time.Unix(1_800_000_000, 0)
	for i := 0; i < 60; i++ {
		h.record(t, 1000, base.Add(time.Duration(i)*time.Second), fmt.Sprintf("e%02d", i))
	}
	assert.Len(t, h.events(t, 1000, brokerapi.Request{}).Events, brokerapi.DefaultAuditEvents)

	got := reasons(h.events(t, 1000, brokerapi.Request{Limit: 3}).Events)
	assert.Equal(t, []string{"e57", "e58", "e59"}, got, "the last events, in order")

	since := base.Add(57 * time.Second)
	got = reasons(h.events(t, 1000, brokerapi.Request{Since: &since}).Events)
	assert.Equal(t, []string{"e57", "e58", "e59"}, got, "since is inclusive")
	got = reasons(h.events(t, 1000, brokerapi.Request{Since: &since, Limit: 2}).Events)
	assert.Equal(t, []string{"e58", "e59"}, got)
	assert.False(t, h.events(t, 1000, brokerapi.Request{Limit: 3}).EventsTruncated)

	_, err := brokerapi.Decode([]byte(`{"op":"audit.events","limit":1001}`))
	require.Error(t, err)
	_, err = brokerapi.Decode([]byte(`{"op":"audit.events","limit":-1}`))
	require.Error(t, err)
}

func TestAuditEventsAreCutToFitAFrame(t *testing.T) {
	h := newAuditHarness(t)
	big := strings.Repeat("x", 60<<10)
	base := time.Unix(1_800_000_000, 0)
	for i := 0; i < 20; i++ {
		h.record(t, 1000, base.Add(time.Duration(i)*time.Second), fmt.Sprintf("%02d%s", i, big))
	}
	resp := h.events(t, 1000, brokerapi.Request{Limit: 20})
	assert.True(t, resp.EventsTruncated)
	require.NotEmpty(t, resp.Events)
	assert.Less(t, len(resp.Events), 20)
	b, err := json.Marshal(resp)
	require.NoError(t, err)
	assert.Less(t, len(b), 1<<20, "the answer fits one frame")
	assert.True(t, strings.HasPrefix(reasons(resp.Events)[len(resp.Events)-1], "19"), "the newest events are kept")
}

func TestAuditVerifyAnswersWithASummaryOnly(t *testing.T) {
	h := newAuditHarness(t)
	h.record(t, 1000, time.Now(), "a")
	h.record(t, 2000, time.Now(), "b")

	resp := h.send(t, 2000, brokerapi.Request{Op: brokerapi.OpAuditVerify})
	require.True(t, resp.OK, resp.Error)
	assert.Empty(t, resp.Events)
	require.NotNil(t, resp.AuditVerify)
	assert.Equal(t, &brokerapi.AuditVerify{OK: true}, resp.AuditVerify, "no count of the log, which would show others' activity")
	b, _ := json.Marshal(resp)
	assert.NotContains(t, string(b), `"uid"`)
	assert.NotContains(t, string(b), "total")

	f, err := os.OpenFile(h.path, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = f.WriteString("not a chain line\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	*h.now = h.now.Add(time.Second)
	resp = h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpAuditVerify})
	require.True(t, resp.OK)
	assert.False(t, resp.AuditVerify.OK)
	assert.Equal(t, 3, resp.AuditVerify.FirstBadLine)
	assert.Equal(t, brokerapi.AuditChainBroken, resp.AuditVerify.Reason, "the parser's text stays in the daemon's log")
	assert.Empty(t, resp.Events)
}

func TestAgentsCannotReadTheAuditLog(t *testing.T) {
	h := newAuditHarness(t)
	h.record(t, 1000, time.Now(), "mine")
	for _, kind := range []callerkind.Kind{callerkind.Agent, callerkind.Service, callerkind.Machine, ""} {
		for _, op := range []brokerapi.Op{brokerapi.OpAuditEvents, brokerapi.OpAuditVerify} {
			resp := h.sendAs(t, peerAs(1000, ""), callerkind.Result{Kind: kind}, brokerapi.Request{Op: op})
			assert.False(t, resp.OK, "%s as %q", op, kind)
			assert.Equal(t, brokerapi.CodeRefused, resp.Code)
			assert.Contains(t, resp.Error, "cannot read the audit log")
			assert.Empty(t, resp.Events)
			assert.Nil(t, resp.AuditVerify)
		}
	}
	assert.Equal(t, []string{"mine"}, reasons(h.events(t, 1000, brokerapi.Request{}).Events), "the person still can")
}

func TestAuditReadsAreThrottledPerUser(t *testing.T) {
	h := newAuditHarness(t)
	h.record(t, 1000, time.Now(), "mine")
	read := func(uid uint32) brokerapi.Response {
		return h.send(t, uid, brokerapi.Request{Op: brokerapi.OpAuditEvents})
	}
	for i := 0; i < 5; i++ {
		require.True(t, read(1000).OK, "burst read %d", i)
	}
	resp := read(1000)
	assert.False(t, resp.OK)
	assert.Equal(t, brokerapi.CodeUnavailable, resp.Code)
	assert.Equal(t, brokerapi.AuditBusy, resp.Error)
	assert.True(t, read(2000).OK, "another user has their own allowance")

	*h.now = h.now.Add(500 * time.Millisecond)
	assert.True(t, read(1000).OK, "two a second are refilled")
	assert.False(t, read(1000).OK)
	*h.now = h.now.Add(time.Second)
	assert.True(t, read(1000).OK)
	*h.now = h.now.Add(time.Second)
	assert.True(t, h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpAuditVerify}).OK, "verify shares the allowance")
}

func TestAnAuditScanIsSingleFlightPerUserWithAGlobalLimit(t *testing.T) {
	entered, release := make(chan struct{}, 8), make(chan struct{})
	h := newAuditHarness(t)
	h.srv.cfg.AuditScan = func(time.Time) ([]audit.Event, error) {
		entered <- struct{}{}
		<-release
		return nil, nil
	}
	results := make(chan brokerapi.Response, maxAuditScans)
	for i := range maxAuditScans {
		go func() { results <- h.send(t, uint32(1000+i), brokerapi.Request{Op: brokerapi.OpAuditEvents}) }()
		<-entered
	}

	// A user whose scan is running cannot start a second one.
	resp := h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpAuditVerify})
	assert.False(t, resp.OK)
	assert.Equal(t, brokerapi.AuditBusy, resp.Error)
	// Nor can a fifth user, while the daemon is at its limit.
	resp = h.send(t, 5000, brokerapi.Request{Op: brokerapi.OpAuditEvents})
	assert.False(t, resp.OK)
	assert.Equal(t, brokerapi.AuditBusy, resp.Error)

	close(release)
	for range maxAuditScans {
		assert.True(t, (<-results).OK)
	}
	assert.True(t, h.send(t, 5000, brokerapi.Request{Op: brokerapi.OpAuditVerify}).OK, "the slots are free again")
}

func TestOneUsersScanDoesNotStarveAnother(t *testing.T) {
	entered, release := make(chan struct{}, 2), make(chan struct{})
	h := newAuditHarness(t)
	h.srv.cfg.AuditScan = func(time.Time) ([]audit.Event, error) {
		entered <- struct{}{}
		<-release
		return nil, nil
	}
	first := make(chan brokerapi.Response, 1)
	go func() { first <- h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpAuditEvents}) }()
	<-entered
	second := make(chan brokerapi.Response, 1)
	go func() { second <- h.send(t, 2000, brokerapi.Request{Op: brokerapi.OpAuditEvents}) }()
	<-entered // another user's scan starts while the first is running
	close(release)
	assert.True(t, (<-first).OK)
	assert.True(t, (<-second).OK)
}

func TestADaemonEventCannotCarryAUID(t *testing.T) {
	h := newAuditHarness(t)
	require.NoError(t, h.srv.cfg.Audit.Emit(context.Background(), audit.Event{Action: audit.ActionSet, Outcome: audit.OutcomeOK, Extra: map[string]any{"uid": uint32(1000), "reason": "forged"}}))
	assert.Empty(t, h.events(t, 1000, brokerapi.Request{}).Events)
}

// The raw emitter is for the daemon's own events. A partition's components get
// the partition's stamped one: nothing built for a partition may read cfg.Audit.
func TestNoPartitionComponentIsGivenTheRawEmitter(t *testing.T) {
	fset := token.NewFileSet()
	for _, file := range []string{"server.go", "partition_sessions.go", "approvals.go"} {
		f, err := parser.ParseFile(fset, file, nil, 0)
		require.NoError(t, err)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name == "auditFor" || fn.Name.Name == "New" {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Audit" {
					if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "cfg" {
						t.Errorf("%s: %s reads cfg.Audit; use the partition's stamped emitter", fset.Position(sel.Pos()), fn.Name.Name)
					}
				}
				return true
			})
		}
	}
}

func TestAuditReadsAreUnavailableWithoutALog(t *testing.T) {
	h := newHarness(t, nil)
	for _, op := range []brokerapi.Op{brokerapi.OpAuditEvents, brokerapi.OpAuditVerify} {
		resp := h.send(t, 1000, brokerapi.Request{Op: op})
		assert.False(t, resp.OK)
		assert.Equal(t, brokerapi.CodeUnavailable, resp.Code, op)
	}
	h = newHarness(t, func(c *Config) {
		c.AuditScan = func(time.Time) ([]audit.Event, error) { return nil, errors.New("/var/lib/keylatch/audit: boom") }
	})
	resp := h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpAuditEvents})
	assert.False(t, resp.OK)
	assert.NotContains(t, resp.Error, "/var/lib", "the cause stays in the daemon's log")
}

func TestStampUIDOverwritesAndDoesNotMutate(t *testing.T) {
	rec := &recorder{}
	extra := map[string]any{"uid": uint32(2000), "reason": "x"}
	require.NoError(t, stampUID(rec, 1000).Emit(context.Background(), audit.Event{Action: audit.ActionSet, Extra: extra}))
	assert.Equal(t, uint32(1000), rec.events[0].Extra["uid"])
	assert.Equal(t, uint32(2000), extra["uid"], "the caller's map is left as it was")

	rec.fail = errors.New("down")
	assert.Error(t, stampUID(rec, 1000).Emit(context.Background(), audit.Event{}))
	assert.Nil(t, stampUID(nil, 1000))
}

func TestPartitionComponentsAreHandedStampedEmitters(t *testing.T) {
	var sink GatewayPartition
	h := newHarness(t, func(c *Config) {
		c.Gateway = func(_ context.Context, p GatewayPartition) (string, error) { sink = p; return "127.0.0.1:1", nil }
	})
	_, err := h.srv.partition(context.Background(), 1234)
	require.NoError(t, err)
	require.NotNil(t, sink.Audit)
	require.NoError(t, sink.Audit.Log(context.Background(), audit.Event{Action: audit.ActionGatewayCall, Outcome: audit.OutcomeOK}))
	require.NoError(t, sink.Audit.Ready())
	assert.Equal(t, uint32(1234), h.rec.events[len(h.rec.events)-1].Extra["uid"])
}

func TestEventUID(t *testing.T) {
	for _, tc := range []struct {
		v  any
		ok bool
	}{{float64(1000), true}, {float64(-1), false}, {float64(1 << 33), false}, {1.5, false}, {"1000", false}, {nil, false}} {
		_, ok := eventUID(audit.Event{Extra: map[string]any{"uid": tc.v}})
		assert.Equal(t, tc.ok, ok, "%v", tc.v)
	}
}
