//go:build unix

package brokerd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/gateway/approval"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// No human-only action depends on classification (docs/security/classification.md): no
// human-only action depends on what a caller was classified as. These tests
// run every broker and control operation as a caller that is wrongly
// classified host, and as one that slipped out of its agent scope, on a daemon
// where nobody answers the presence prompt.

const (
	scopeID     = "escape1"
	scopeCgroup = "/user.slice/user-1000.slice/user@1000.service/app.slice/keylatch-agent-" + scopeID + ".scope"
	// movedCgroup is where an agent-scope process went after writing its pid into
	// another cgroup.procs it owns (the scope escape).
	movedCgroup = "/user.slice/user-1000.slice/user@1000.service/app.slice/escaped.scope"
)

// callerRow is one way a caller can be misclassified.
type callerRow struct {
	name string
	res  func(t *testing.T, h *harness) callerkind.Result
	peer control.Peer
}

func classifyAt(h *harness, cgroup string) callerkind.Result {
	return h.srv.callers.Peer(callerkind.Evidence{PID: 4242, SharesNamespaces: true, Cgroup: cgroup})
}

func misclassifiedCallers() []callerRow {
	return []callerRow{
		{"host (literal)", func(*testing.T, *harness) callerkind.Result { return host }, peerAs(1000, "")},
		{"no agent scope at all", func(t *testing.T, h *harness) callerkind.Result {
			r := classifyAt(h, "")
			if r.Kind != callerkind.Host {
				t.Fatalf("a peer with no cgroup is %s, want host", r.Kind)
			}
			return r
		}, peerAs(1000, "")},
		{"outside every registered scope", func(t *testing.T, h *harness) callerkind.Result {
			if _, err := h.srv.sessions.Register(1000, scopeID, scopeCgroup); err != nil {
				t.Fatal(err)
			}
			r := classifyAt(h, "/user.slice/user-1000.slice/user@1000.service/app.slice/terminal.scope")
			if r.Kind != callerkind.Host {
				t.Fatalf("a peer outside the scope is %s, want host", r.Kind)
			}
			return r
		}, peerAs(1000, "/user.slice/user-1000.slice/user@1000.service/app.slice/terminal.scope")},
		{"agent-scope process that moved its pid to another cgroup", func(t *testing.T, h *harness) callerkind.Result {
			if _, err := h.srv.sessions.Register(1000, scopeID, scopeCgroup); err != nil {
				t.Fatal(err)
			}
			if r := classifyAt(h, scopeCgroup+"/child"); r.Kind != callerkind.Agent {
				t.Fatalf("before the escape the process is %s, want agent", r.Kind)
			}
			r := classifyAt(h, movedCgroup)
			if r.Kind != callerkind.Host {
				t.Fatalf("after the escape the process is %s, want host", r.Kind)
			}
			return r
		}, peerAs(1000, movedCgroup)},
	}
}

type opCase struct {
	// humanOnly ops change policy, secrets, keys or enrolment and so need a
	// proof in dispatch; the others are listed with why they are open.
	humanOnly bool
	why       string
	req       func() brokerapi.Request
	// prep seeds the state the op acts on (with presence answering) and returns
	// a function that reports whether the action has happened since. Nil when
	// the effect cannot be observed; observed says why.
	prep     func(t *testing.T, h *harness) func() bool
	observed string
}

var someFiles = map[string][]byte{"policy.json": []byte(`{"default_deny":false}`)}

func newOpHarness(t *testing.T) *harness {
	t.Helper()
	units := &fakeUnits{info: map[string]UnitInfo{
		"x.service": {FragmentPath: "/etc/systemd/system/x.service", ExecStart: "{ path=/usr/bin/x }", SHA256: strings.Repeat("a1", 32)},
	}}
	return newHarness(t, func(c *Config) { c.Units = units })
}

func putSecret(t *testing.T, h *harness, path string) {
	t.Helper()
	p, err := h.srv.partition(t.Context(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.Put(t.Context(), path, []byte("v")); err != nil {
		t.Fatal(err)
	}
}

func hasSecret(t *testing.T, h *harness, path string) bool {
	t.Helper()
	p, _ := h.srv.partition(t.Context(), 1000)
	entries, _ := p.store.List(t.Context(), "")
	for _, e := range entries {
		if e.Path == path {
			return true
		}
	}
	return false
}

// provenSend sends req with a proof obtained while the human approves.
func provenSend(t *testing.T, h *harness, req brokerapi.Request) {
	t.Helper()
	if resp := h.send(t, 1000, h.proven(t, 1000, req)); !resp.OK {
		t.Fatalf("setup %s: %+v", req.Op, resp)
	}
}

func brokerOps() map[brokerapi.Op]opCase {
	nonce := bytes.Repeat([]byte{1}, 16)
	secretCase := func(op brokerapi.Op, path string, mk func() brokerapi.Request) opCase {
		return opCase{humanOnly: true, req: mk, prep: func(t *testing.T, h *harness) func() bool {
			putSecret(t, h, "app-db/value")
			if op == brokerapi.OpSecretDelete {
				putSecret(t, h, path)
				return func() bool { return !hasSecret(t, h, path) }
			}
			return func() bool { return hasSecret(t, h, path) }
		}}
	}
	policyMoved := func(t *testing.T, h *harness) func() bool {
		return func() bool {
			p, _ := h.srv.partition(t.Context(), 1000)
			return p.policy.Verify().State == PolicySigned
		}
	}
	return map[brokerapi.Op]opCase{
		brokerapi.OpPolicyAccept: {humanOnly: true, req: func() brokerapi.Request { return brokerapi.Request{Op: brokerapi.OpPolicyAccept, Files: someFiles} }, prep: policyMoved},
		brokerapi.OpPolicyImport: {humanOnly: true, req: func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpPolicyImport, Bundle: &brokerapi.Bundle{Files: someFiles, KeyID: "k", Signature: []byte("s")}}
		}, prep: policyMoved},
		brokerapi.OpSecretSet: secretCase(brokerapi.OpSecretSet, "app/new", func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "app/new", Value: []byte("v")}
		}),
		brokerapi.OpSecretDelete: secretCase(brokerapi.OpSecretDelete, "app/keep", func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpSecretDelete, Path: "app/keep"}
		}),
		brokerapi.OpMigrateImport: secretCase(brokerapi.OpMigrateImport, "app/mig", func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpMigrateImport, Nonce: nonce, Items: []brokerapi.Item{{Path: "app/mig", Value: []byte("v")}}}
		}),
		brokerapi.OpMigrateSources: secretCase(brokerapi.OpMigrateSources, "app/src", func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpMigrateSources, Nonce: nonce, Items: []brokerapi.Item{{Path: "app/src", Value: []byte("v"), Source: "env:X"}}}
		}),
		brokerapi.OpMigrateExport: {humanOnly: true, req: func() brokerapi.Request { return brokerapi.Request{Op: brokerapi.OpMigrateExport} },
			prep: func(t *testing.T, h *harness) func() bool {
				putSecret(t, h, "app/keep")
				return func() bool { return h.rec.count(audit.ActionBrokerExport) > 0 } // the export is audited before the values are returned
			}},
		brokerapi.OpRotateKeys: {humanOnly: true, req: func() brokerapi.Request { return brokerapi.Request{Op: brokerapi.OpRotateKeys} },
			prep: func(t *testing.T, h *harness) func() bool {
				old := h.srv.cfg.Keys.KeyID()
				return func() bool { return h.srv.cfg.Keys.KeyID() != old || h.srv.cfg.Keys.Pending() }
			}},
		brokerapi.OpSyncApply: {humanOnly: true, req: func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpSyncApply, Sync: &brokerapi.SyncRequest{}}
		},
			observed: "needs a manifest and live targets to have an effect; the refusal is observed through the response code, and sync_test.go covers the effect with a proof"},
		brokerapi.OpSyncRotate: {humanOnly: true, req: func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpSyncRotate, Sync: &brokerapi.SyncRequest{}}
		},
			observed: "as sync.apply"},
		brokerapi.OpServiceEnroll: {humanOnly: true, req: func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: &brokerapi.ServiceRequest{Connection: "app-db", Scope: "system", Units: []string{"x.service"}}}
		}, prep: func(t *testing.T, h *harness) func() bool {
			putSecret(t, h, "app-db/value")
			return func() bool { return len(h.srv.services().ownedBy(1000)) > 0 }
		}},
		brokerapi.OpServiceRevoke: {humanOnly: true, req: func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpServiceRevoke, Service: &brokerapi.ServiceRequest{Connection: "app-db", Unit: "x.service", Scope: "system"}}
		}, prep: func(t *testing.T, h *harness) func() bool {
			putSecret(t, h, "app-db/value")
			provenSend(t, h, brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: &brokerapi.ServiceRequest{Connection: "app-db", Scope: "system", Units: []string{"x.service"}}})
			return func() bool { return len(h.srv.services().ownedBy(1000)) == 0 }
		}},
		brokerapi.OpMachineIssue: {humanOnly: true, req: func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpMachineIssue, Machine: &brokerapi.MachineRequest{Name: "m", Domain: "d", Caps: []string{"call"}, PublicKey: machinePub(), TTLSeconds: 60}}
		}, prep: func(t *testing.T, h *harness) func() bool {
			return func() bool { return len(h.srv.machineStore().ownedBy(1000)) > 0 }
		}},
		brokerapi.OpMachineRevoke: {humanOnly: true, req: func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpMachineRevoke, Machine: &brokerapi.MachineRequest{Name: "m"}}
		}, prep: func(t *testing.T, h *harness) func() bool {
			provenSend(t, h, brokerapi.Request{Op: brokerapi.OpMachineIssue, Machine: &brokerapi.MachineRequest{Name: "m", Domain: "d", Caps: []string{"call"}, PublicKey: machinePub(), TTLSeconds: 60}})
			return func() bool {
				for _, r := range h.srv.machineStore().ownedBy(1000) {
					if r.Name == "m" && r.Revoked {
						return true
					}
				}
				return false
			}
		}},
		brokerapi.OpMachineListen: {humanOnly: true, req: func() brokerapi.Request {
			return brokerapi.Request{Op: brokerapi.OpMachineListen, Machine: &brokerapi.MachineRequest{Listen: "127.0.0.1:47831"}}
		}, prep: func(t *testing.T, h *harness) func() bool {
			return func() bool { _, err := os.Stat(h.srv.listenFile()); return err == nil }
		}},

		// Not privileged: each says why that is safe for a caller that is not proven.
		brokerapi.OpApprovalDecide:  {why: "presence inside the handler, checked in TestMisclassifiedApprovalDecide"},
		brokerapi.OpPresenceBegin:   {why: "is the prompt itself: the human answers it, the proof is bound to the request"},
		brokerapi.OpPresenceHelper:  {why: "a helper holds no authority: only a signature from the registered key is a proof"},
		brokerapi.OpStatus:          {why: "version, key id, counts"},
		brokerapi.OpSecretList:      {why: "paths and versions, never values"},
		brokerapi.OpPolicyCheck:     {why: "verification state of the stored policy"},
		brokerapi.OpPolicyExport:    {why: "the signed policy files, which the user's agents can read from the config anyway"},
		brokerapi.OpAuditHead:       {why: "hash and count of the audit chain"},
		brokerapi.OpApprovalList:    {why: "pending approvals; deciding needs presence"},
		brokerapi.OpSyncDiff:        {why: "read-only diff; the engine sends a value only to the hosts of its own provider (verifyAllowlist)"},
		brokerapi.OpSyncDrift:       {why: "read-only drift check, as sync.diff"},
		brokerapi.OpServiceList:     {why: "units and drift, no capability and no value"},
		brokerapi.OpServiceRelease:  {why: "needs the capability and an enrolled systemd unit cgroup; agents are refused"},
		brokerapi.OpMachineList:     {why: "names and domains"},
		brokerapi.OpSessionRegister: {why: "can only restrict more processes; see the registration gap in docs/security/classification.md"},
		brokerapi.OpSessionEnd:      {why: "ending a scope only reduces classification accuracy; see the gap in docs/security/classification.md"},
		brokerapi.OpSessionVerify:   {why: "checks a ticket the caller already holds"},
	}
}

func machinePub() []byte {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	return pub
}

// constOps returns the Op constants declared in every non-test file of dir.
func constOps(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "Op" {
					continue
				}
				for _, v := range vs.Values {
					if bl, ok := v.(*ast.BasicLit); ok {
						out = append(out, strings.Trim(bl.Value, `"`))
					}
				}
			}
		}
	}
	return out
}

// requireOps guards the parser: a refactor that hides the constants from it
// must fail here rather than leave the completeness check empty.
func requireOps(t *testing.T, got []string, min int, known ...string) {
	t.Helper()
	if len(got) < min {
		t.Fatalf("found %d operation constants, want at least %d: the audit would be vacuous", len(got), min)
	}
	for _, k := range known {
		if !slices.Contains(got, k) {
			t.Fatalf("operation %q was not found: the parser no longer sees the constants", k)
		}
	}
}

// A new operation must be placed in this audit before it can ship: it fails
// here until it is listed as human-only or as open with a reason.
func TestEveryBrokerOpIsClassified(t *testing.T) {
	ops := brokerOps()
	names := constOps(t, "../brokerapi")
	requireOps(t, names, 30, "policy.accept", "secret.set", "service.enroll", "machine.issue", "approval.decide")
	for _, name := range names {
		c, ok := ops[brokerapi.Op(name)]
		if !ok {
			t.Errorf("%s is not in the misclassification table", name)
			continue
		}
		if !c.humanOnly && c.why == "" {
			t.Errorf("%s is open and gives no reason", name)
		}
		if c.humanOnly && c.prep == nil && c.observed == "" {
			t.Errorf("%s is human-only with no observable effect and no reason", name)
		}
	}
	for op, c := range ops {
		if c.humanOnly != brokerapi.Privileged(op) && op != brokerapi.OpApprovalDecide && op != brokerapi.OpPresenceBegin {
			t.Errorf("%s: the table says humanOnly=%v and brokerapi.Privileged disagrees", op, c.humanOnly)
		}
	}
}

func assertNoMutation(t *testing.T, h *harness, what string, from int) {
	t.Helper()
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	for _, e := range h.rec.events[from:] {
		if e.Outcome == audit.OutcomeOK && e.Action != audit.ActionPresenceDecision {
			t.Errorf("%s: recorded a successful %s", what, e.Action)
		}
	}
}

var nobody = errors.New("nobody is at the machine")

func TestMisclassifiedCallersGainNothingWithoutPresence(t *testing.T) {
	for _, row := range misclassifiedCallers() {
		for op, c := range brokerOps() {
			if !c.humanOnly {
				continue
			}
			t.Run(row.name+"/"+string(op), func(t *testing.T) {
				h := newOpHarness(t)
				var changed func() bool
				if c.prep != nil {
					changed = c.prep(t, h)
				}
				h.pres.err = nobody
				mark := h.rec.size()
				res := row.res(t, h)
				before := h.rec.count(audit.ActionPresenceDecision)
				send := func(req brokerapi.Request) brokerapi.Response {
					return h.sendAs(t, row.peer, res, req)
				}

				if resp := send(c.req()); resp.OK || resp.Code != brokerapi.CodePresenceRequired {
					t.Fatalf("no proof: %+v", resp)
				}
				forged := c.req()
				forged.Proof = strings.Repeat("ab", brokerapi.ProofLen)
				if resp := send(forged); resp.OK || resp.Code != brokerapi.CodePresenceRequired {
					t.Fatalf("forged proof: %+v", resp)
				}
				target := c.req()
				if resp := send(brokerapi.Request{Op: brokerapi.OpPresenceBegin, Target: &target}); resp.OK || resp.Proof != nil || resp.Code != brokerapi.CodePresenceRequired {
					t.Fatalf("presence.begin without a human: %+v", resp)
				}
				if changed != nil && changed() {
					t.Fatal("the action happened")
				}
				if h.rec.count(audit.ActionPresenceDecision) == before {
					t.Error("the refusals were not audited")
				}
				assertNoMutation(t, h, string(op), mark)
			})
		}
	}
}

// With a human answering, the same misclassified host does each family of
// action: presence, not classification, is the gate. The proof is for one
// request, one user and one use.
func TestMisclassifiedHostWithAProofDoesTheActionOnce(t *testing.T) {
	for op, c := range brokerOps() {
		if !c.humanOnly || c.prep == nil {
			continue
		}
		t.Run(string(op), func(t *testing.T) {
			h := newOpHarness(t)
			changed := c.prep(t, h)
			res := classifyAt(h, movedCgroup)
			peer := peerAs(1000, movedCgroup)
			if changed() {
				t.Fatal("the effect is already visible before the action")
			}

			// A proof issued for a different request is worth nothing here.
			other := h.proven(t, 1000, brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "zz/other", Value: []byte("v")})
			redirected := c.req()
			redirected.Proof = other.Proof
			if resp := h.sendAs(t, peer, res, redirected); resp.OK || changed() {
				t.Fatalf("a proof for another request authorized %s: %+v", op, resp)
			}
			// So is a proof issued to another user.
			foreign := h.proven(t, 1001, c.req())
			if resp := h.sendAs(t, peer, res, foreign); resp.OK || changed() {
				t.Fatalf("a proof issued to another user authorized %s: %+v", op, resp)
			}
			// A valid proof works, once.
			req := h.proven(t, 1000, c.req())
			resp := h.sendAs(t, peer, res, req)
			if !resp.OK {
				t.Fatalf("a host holding a valid proof was refused: %+v", resp)
			}
			if !changed() {
				t.Fatal("the action reported success and changed nothing")
			}
			if resp := h.sendAs(t, peer, res, req); resp.OK || resp.Code != brokerapi.CodePresenceRequired {
				t.Fatalf("a spent proof was accepted again: %+v", resp)
			}
		})
	}
}

// The handlers of human-only actions refuse a request that did not pass
// authorize, so a future route around dispatch does not skip the proof. The
// sync and machine handlers live in sync.go and machines.go, which this
// package's gates do not cover: they rely on dispatch alone (open gap).
func TestHumanOnlyHandlersRefuseWithoutAuthorize(t *testing.T) {
	h := newOpHarness(t)
	p, err := h.srv.partition(t.Context(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	a := &admin{s: h.srv, p: p}
	for op, c := range brokerOps() {
		if !c.humanOnly {
			continue
		}
		req := c.req()
		var resp brokerapi.Response
		switch op {
		case brokerapi.OpSecretSet:
			resp = a.setSecret(t.Context(), host, req)
		case brokerapi.OpSecretDelete:
			resp = a.deleteSecret(t.Context(), host, req)
		case brokerapi.OpPolicyAccept, brokerapi.OpPolicyImport:
			resp = a.changePolicy(t.Context(), host, req, func() error { return nil })
		case brokerapi.OpMigrateImport, brokerapi.OpMigrateSources:
			resp = a.migrateIn(t.Context(), host, req)
		case brokerapi.OpMigrateExport:
			resp = a.migrateOut(t.Context(), host, req)
		case brokerapi.OpRotateKeys:
			resp = a.rotate(t.Context(), host, req)
		case brokerapi.OpServiceEnroll:
			resp = a.enrollService(t.Context(), host, req)
		case brokerapi.OpServiceRevoke:
			resp = a.revokeService(t.Context(), host, req)
		default:
			continue
		}
		if resp.OK || resp.Code != brokerapi.CodePresenceRequired {
			t.Errorf("%s handler served a request that did not pass authorize: %+v", op, resp)
		}
	}
	ctx := context.WithValue(t.Context(), provenKey{}, brokerapi.OpSecretSet)
	if resp := a.rotate(ctx, host, brokerapi.Request{Op: brokerapi.OpRotateKeys}); resp.OK {
		t.Error("a context proven for secret.set served keys.rotate")
	}
}

func TestMisclassifiedApprovalDecide(t *testing.T) {
	for _, row := range misclassifiedCallers() {
		t.Run(row.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.pres.err = nobody
			p, err := h.srv.partition(t.Context(), 1000)
			if err != nil {
				t.Fatal(err)
			}
			dir := paths.ApprovalsDir(p.env)
			ar, err := approval.RequestNewPlan(t.Context(), dir, "agent", "run:D5", "app", "hash", `argv: ["x"]`, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			res := row.res(t, h)
			resp := h.sendAs(t, row.peer, res, brokerapi.Request{Op: brokerapi.OpApprovalDecide, Approval: &brokerapi.ApprovalDecision{Token: ar.Token, Digest: approval.Digest(ar), Decision: "approve"}})
			if resp.OK || resp.Code != brokerapi.CodePresenceRequired {
				t.Fatalf("approved without presence: %+v", resp)
			}
			cur, err := approval.Get(t.Context(), dir, ar.Token)
			if err != nil || cur.Status != approval.StatusPending || cur.PresenceDigest != "" {
				t.Fatalf("the approval changed: %+v, %v", cur, err)
			}
			assertNoMutation(t, h, "approval.decide", 0)
		})
	}
}

// A caller with evidence against it (agent, service, machine, or a kind that
// is empty) never reaches a presence prompt for any human-only route.
func TestCallersWithEvidenceNeverPrompt(t *testing.T) {
	for _, kind := range []callerkind.Kind{callerkind.Agent, callerkind.Service, callerkind.Machine, ""} {
		t.Run(string(kind), func(t *testing.T) {
			h := newHarness(t, nil)
			p, err := h.srv.partition(t.Context(), 1000)
			if err != nil {
				t.Fatal(err)
			}
			ar, err := approval.RequestNewPlan(t.Context(), paths.ApprovalsDir(p.env), "agent", "run:D5", "app", "hash", `argv: ["x"]`, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			res := callerkind.Result{Kind: kind}
			target := brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "app/n", Value: []byte("v")}
			for _, req := range []brokerapi.Request{
				{Op: brokerapi.OpPresenceBegin, Target: &target},
				{Op: brokerapi.OpApprovalDecide, Approval: &brokerapi.ApprovalDecision{Token: ar.Token, Digest: approval.Digest(ar), Decision: "approve"}},
				h.proven(t, 1000, target),
			} {
				if resp := h.sendAs(t, peerAs(1000, ""), res, req); resp.OK {
					t.Errorf("%s served %s", kind, req.Op)
				}
			}
			if n := len(h.pres.subjects); n != 1 {
				t.Errorf("%d prompts, want only the one the test used to obtain a proof", n)
			}
		})
	}
}

func TestHelperRegistrationNeedsAnEligibleCaller(t *testing.T) {
	for _, kind := range []callerkind.Kind{callerkind.Agent, callerkind.Service, callerkind.Machine, ""} {
		t.Run(string(kind), func(t *testing.T) {
			h := newHarness(t, func(c *Config) { c.Helpers = NewHelperHub() })
			p, err := h.srv.partition(t.Context(), 1000)
			if err != nil {
				t.Fatal(err)
			}
			server, client := pair(t)
			go (&admin{s: h.srv, p: p}).serveHelper(t.Context(), server, peerAs(1000, ""), callerkind.Result{Kind: kind})
			var resp brokerapi.Response
			_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
			if err := json.NewDecoder(client).Decode(&resp); err != nil || resp.OK {
				t.Fatalf("helper registration: %+v, %v", resp, err)
			}
			if h.srv.cfg.Helpers.Connected(1000) {
				t.Fatal("the helper is registered")
			}
		})
	}
}

// Three declined prompts lock the user out of further prompts for five
// minutes, and the lockout is audited and ends on time.
func TestDeclinedPromptsLockOut(t *testing.T) {
	h := newHarness(t, nil)
	h.pres.err = presence.ErrDenied
	target := brokerapi.Request{Op: brokerapi.OpSecretSet, Path: "app/n", Value: []byte("v")}
	begin := func() brokerapi.Response {
		return h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpPresenceBegin, Target: &target})
	}
	for i := 0; i < LockoutAfter; i++ {
		if resp := begin(); resp.OK {
			t.Fatal("a declined prompt gave a proof")
		}
	}
	prompts := len(h.pres.subjects)
	if resp := begin(); resp.OK || resp.Code != brokerapi.CodeRefused {
		t.Fatalf("during the lockout: %+v", resp)
	}
	if len(h.pres.subjects) != prompts {
		t.Fatal("a prompt was shown during the lockout")
	}
	// The approval route and key edits share it.
	if err := h.srv.keyPresence(1000)(t.Context(), peerAs(1000, ""), presence.ActionKeyAllow, "s"); !errors.Is(err, ErrPresenceLocked) {
		t.Fatalf("key presence during the lockout: %v", err)
	}
	// Another process group of the same user is not locked out: an agent that
	// keeps asking does not lock the human's own prompts.
	if resp := h.sendAs(t, peerAs(1000, "/user.slice/human.scope"), host, brokerapi.Request{Op: brokerapi.OpPresenceBegin, Target: &target}); resp.Code == brokerapi.CodeRefused {
		t.Fatalf("another control group was locked out: %+v", resp)
	}
	// Another user is not locked out.
	if resp := h.send(t, 1001, brokerapi.Request{Op: brokerapi.OpPresenceBegin, Target: &target}); resp.Code == brokerapi.CodeRefused {
		t.Fatalf("another user was locked out: %+v", resp)
	}
	*h.now = h.now.Add(LockoutFor + time.Second)
	h.pres.err = nil
	if resp := begin(); !resp.OK {
		t.Fatalf("after the lockout: %+v", resp)
	}
	var locked bool
	h.rec.mu.Lock()
	for _, e := range h.rec.events {
		if r, _ := e.Extra["reason"].(string); strings.Contains(r, "locked out") {
			locked = true
		}
	}
	h.rec.mu.Unlock()
	if !locked {
		t.Error("the lockout was not audited")
	}
}

// controlCase is one control operation served to a misclassified host. Each
// either asserts what the host gets or says why the operation carries no
// authority of its own.
type controlCase struct {
	noAuthority string
	run         func(t *testing.T, h *harness, p *partition, peer control.Peer)
}

func controlOps() map[control.Op]controlCase {
	return map[control.Op]controlCase{
		control.OpExec: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			for _, v := range []string{"get", "export", "backup", "mint"} {
				resp := controlKeyRequest(t, p, peer, control.Request{Op: control.OpExec, Verb: v})
				if resp.OK || resp.Code != control.CodeRefused || len(resp.Stdout) > 0 || !strings.Contains(resp.Error, "not available to host callers") {
					t.Errorf("exec %s as host: %+v", v, resp)
				}
			}
		}},
		control.OpRunSession: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			resp := controlKeyRequest(t, p, peer, control.Request{Op: control.OpRunSession, Run: &control.RunRequest{Connection: "github", Command: []string{"true"}, Tier: control.TierRaw}})
			if resp.OK || resp.Code != control.CodeRefused || resp.Session != nil || !strings.Contains(resp.Error, "tier D6 injects an uncontained secret and is never served over the socket") {
				t.Errorf("raw as host: %+v", resp)
			}
		}},
		control.OpContained: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			resp := controlKeyRequest(t, p, peer, control.Request{Op: control.OpContained, Run: &control.RunRequest{Connection: "github", Command: []string{"true"}}})
			if resp.OK || resp.Code == "" {
				t.Errorf("a contained run started on a daemon with none configured: %+v", resp)
			}
		}},
		control.OpKey: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			for _, act := range []string{"sign", "decrypt", "verify"} {
				resp := controlKeyRequest(t, p, peer, control.Request{Op: control.OpKey, Key: &control.KeyRequest{Action: act, Connection: "app", Field: "SIGN", Alg: "HS256", Input: []byte("m")}})
				if resp.OK || resp.Code != control.CodeNotFound {
					t.Errorf("key %s without an allowlist entry: %+v", act, resp)
				}
			}
		}},
		control.OpKeyPolicy: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			resp := controlKeyRequest(t, p, peer, control.Request{Op: control.OpKeyPolicy, KeyPolicy: &control.KeyPolicyRequest{
				Action: "allow", Connection: "app", Field: "SIGN", Secret: "keys/sign", Operations: []string{"sign", "decrypt"}, AgentDecrypt: true, PresenceDigest: "forged",
			}})
			if resp.OK || resp.Code != control.CodeRefused {
				t.Errorf("key policy allowed without presence: %+v", resp)
			}
			if _, err := os.Stat(paths.KeyOperations(p.env)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a key policy was published: %v", err)
			}
		}},
		control.OpKeyAgent: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			server, client := pair(t)
			go p.ctl.ServeConn(t.Context(), server, peer)
			if err := json.NewEncoder(client).Encode(control.Request{Op: control.OpKeyAgent, KeyAgent: "ssh"}); err != nil {
				t.Fatal(err)
			}
			var first control.Response
			if err := json.NewDecoder(client).Decode(&first); err != nil || !first.OK {
				t.Fatalf("key agent: %+v, %v", first, err)
			}
			keys, err := agent.NewClient(client).List()
			if err != nil || len(keys) != 0 {
				t.Errorf("an empty allowlist listed %d keys, %v", len(keys), err)
			}
		}},
		control.OpCredential: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			resp := controlKeyRequest(t, p, peer, control.Request{Op: control.OpCredential, Proxy: "none", Credential: &control.CredentialRequest{Protocol: "https", Host: "github.com"}})
			if !resp.OK || resp.Credential != nil {
				t.Errorf("a credential for an unknown session: %+v", resp)
			}
		}},
		control.OpProxy: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			if resp := controlKeyRequest(t, p, peer, control.Request{Op: control.OpProxy, Proxy: "none"}); resp.OK || resp.Code != control.CodeNotFound {
				t.Errorf("a proxy for an unknown session: %+v", resp)
			}
		}},
		control.OpGateway: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			if resp := controlKeyRequest(t, p, peer, control.Request{Op: control.OpGateway}); resp.OK {
				t.Errorf("gateway stream on a daemon with no gateway: %+v", resp)
			}
		}, noAuthority: "a byte pipe to the gateway, which authenticates each request with a session token the caller must hold"},
		control.OpEndSession: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			if resp := controlKeyRequest(t, p, peer, control.Request{Op: control.OpEndSession, Proxy: "none"}); !resp.OK {
				t.Errorf("ending an unknown session: %+v", resp)
			}
		}, noAuthority: "closes a session by an unguessable id the caller must already hold; it only reduces access"},
		control.OpRunExit: {run: func(t *testing.T, h *harness, p *partition, peer control.Peer) {
			controlKeyRequest(t, p, peer, control.Request{Op: control.OpRunExit, RunID: "none"})
		}, noAuthority: "reports an exit status for a run id the caller must already hold; an unknown id changes nothing"},
	}
}

func TestEveryControlOpIsClassified(t *testing.T) {
	names := constOps(t, "../control")
	requireOps(t, names, 10, "key_policy", "exec", "run_session", "contained")
	ops := controlOps()
	for _, name := range names {
		if _, ok := ops[control.Op(name)]; !ok {
			t.Errorf("control op %s is not in the misclassification table", name)
		}
	}
}

func TestMisclassifiedCallersOnControlOps(t *testing.T) {
	for _, row := range misclassifiedCallers() {
		for op, c := range controlOps() {
			t.Run(row.name+"/"+string(op), func(t *testing.T) {
				h := newHarness(t, nil)
				h.pres.err = nobody
				p, err := h.srv.partition(t.Context(), 1000)
				if err != nil {
					t.Fatal(err)
				}
				_ = row.res(t, h) // registers the scope and checks how the peer classifies
				c.run(t, h, p, row.peer)
				assertNoMutation(t, h, string(op), 0)
			})
		}
	}
}

// With a human at the machine the same host does get a key policy edit: the
// presence prompt, not the classification, is what allows it.
func TestHostKeyPolicyEditNeedsPresenceNotKind(t *testing.T) {
	h := newHarness(t, nil)
	p, err := h.srv.partition(t.Context(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	allow := control.Request{Op: control.OpKeyPolicy, KeyPolicy: &control.KeyPolicyRequest{Action: "allow", Connection: "app", Field: "SIGN", Secret: "keys/sign", Operations: []string{"sign"}, Algorithms: []string{"HS256"}}}
	h.pres.err = presence.ErrDenied
	if resp := controlKeyRequest(t, p, peerAs(1000, movedCgroup), allow); resp.OK {
		t.Fatal("allowed with the human refusing")
	}
	h.pres.err = nil
	if resp := controlKeyRequest(t, p, peerAs(1000, movedCgroup), allow); !resp.OK {
		t.Fatalf("a human approved and the edit was refused: %+v", resp)
	}
	if len(h.pres.subjects) == 0 {
		t.Fatal("no presence check ran")
	}
}

// Key use is bounded by the allowlist a human approved, and a misclassified
// host gets exactly what an agent gets: signing where allowed, no decrypting
// without agent_decrypt, the same ssh-agent key list.
func TestKeyUseOfAHostEqualsAnAgent(t *testing.T) {
	h := newHarness(t, nil)
	p, err := h.srv.partition(t.Context(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(edKey, "")
	if err != nil {
		t.Fatal(err)
	}
	for path, val := range map[string][]byte{"keys/sign": bytes.Repeat([]byte{1}, 32), "keys/dec": bytes.Repeat([]byte{2}, 32), "keys/ssh": pem.EncodeToMemory(block)} {
		if _, err := p.store.Put(t.Context(), path, val); err != nil {
			t.Fatal(err)
		}
	}
	for _, kp := range []control.KeyPolicyRequest{
		{Action: "allow", Connection: "app", Field: "SIGN", Secret: "keys/sign", Operations: []string{"sign"}, Algorithms: []string{"HS256"}},
		{Action: "allow", Connection: "app", Field: "DEC", Secret: "keys/dec", Operations: []string{"decrypt"}, Algorithms: []string{"A256GCM"}},
		{Action: "allow", Connection: "app", Field: "SSH", Secret: "keys/ssh", SSHAgent: true},
	} {
		if resp := controlKeyRequest(t, p, peerAs(1000, movedCgroup), control.Request{Op: control.OpKeyPolicy, KeyPolicy: &kp}); !resp.OK {
			t.Fatalf("allow %s: %+v", kp.Field, resp)
		}
	}
	type outcome struct {
		sign, decrypt control.Response
		ssh           []string
	}
	run := func() outcome {
		var o outcome
		o.sign = controlKeyRequest(t, p, peerAs(1000, movedCgroup), control.Request{Op: control.OpKey, Key: &control.KeyRequest{Action: "sign", Connection: "app", Field: "SIGN", Alg: "HS256", Input: []byte("m")}})
		o.decrypt = controlKeyRequest(t, p, peerAs(1000, movedCgroup), control.Request{Op: control.OpKey, Key: &control.KeyRequest{Action: "decrypt", Connection: "app", Field: "DEC", Alg: "A256GCM", Input: bytes.Repeat([]byte{3}, 40)}})
		server, client := pair(t)
		go p.ctl.ServeConn(t.Context(), server, peerAs(1000, movedCgroup))
		_ = json.NewEncoder(client).Encode(control.Request{Op: control.OpKeyAgent, KeyAgent: "ssh"})
		var first control.Response
		if err := json.NewDecoder(client).Decode(&first); err != nil || !first.OK {
			t.Fatalf("key agent: %+v, %v", first, err)
		}
		keys, err := agent.NewClient(client).List()
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			o.ssh = append(o.ssh, k.Format+" "+k.Comment+" "+string(k.Blob))
		}
		return o
	}
	asHost := run()
	h.srv.callers.Chain = func(int) []llmcontext.Process { return []llmcontext.Process{{PID: 4242, Names: []string{"claude"}}} }
	asAgent := run()

	if !asHost.sign.OK || !asAgent.sign.OK {
		t.Fatalf("sign: host %+v, agent %+v", asHost.sign, asAgent.sign)
	}
	if asHost.decrypt.OK || asHost.decrypt.Code != control.CodeRefused {
		t.Fatalf("host decrypt without agent_decrypt: %+v", asHost.decrypt)
	}
	if asHost.decrypt.Code != asAgent.decrypt.Code || strings.ReplaceAll(asHost.decrypt.Error, "host", "agent") != asAgent.decrypt.Error {
		t.Fatalf("decrypt differs: host %+v, agent %+v", asHost.decrypt, asAgent.decrypt)
	}
	if len(asHost.ssh) != 1 || !slices.Equal(asHost.ssh, asAgent.ssh) {
		t.Fatalf("ssh-agent listings differ: host %d keys, agent %d keys", len(asHost.ssh), len(asAgent.ssh))
	}
}

func (r *recorder) size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

// The prompt for a policy change shows what it widens against the policy in
// force, and names the process that asked.
func TestPolicyPromptShowsWhatWidens(t *testing.T) {
	h := newHarness(t, nil)
	var shown string
	h.srv.presence.Method = approvalPrompt(func(_ context.Context, _ Subject, _, summary string) error {
		shown = summary
		return nil
	})
	p, err := h.srv.partition(t.Context(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.policy.Accept(map[string][]byte{"policy.json": []byte(`{"default_deny":true}`)}, "d"); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"policy.json":          []byte(`{"default_deny":true}`),
		"policy.d/github.json": []byte(`{"schema_version":2,"connection":"github","callers":{"host":{"allow":true,"tiers":["D5"],"approval":"auto"}}}`),
	}
	target := brokerapi.Request{Op: brokerapi.OpPolicyAccept, Files: files}
	if resp := h.send(t, 1000, brokerapi.Request{Op: brokerapi.OpPresenceBegin, Target: &target}); !resp.OK {
		t.Fatalf("presence.begin: %+v", resp)
	}
	for _, want := range []string{`1 added "policy.d/github.json"`, `widens: "policy.d/github.json" allows caller "host: tiers D5, approval auto"`} {
		if !strings.Contains(shown, want) {
			t.Errorf("the prompt lacks %q:\n%s", want, shown)
		}
	}
}
