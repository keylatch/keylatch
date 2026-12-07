package gateway_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/budget"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/policy"
)

// budgetEnv is an environment whose gateway state lives under dir.
func budgetEnv(dir string) llmcontext.Lookup {
	return func(k string) string {
		if k == "KEYLATCH_GATEWAY_DIR" {
			return dir
		}
		return llmcontext.DefaultLookup(k)
	}
}

// budgetPolicy allows every request and gives the rule that allows them a
// budget of max requests per window, or none when max is 0.
func budgetPolicy(t *testing.T, max int, window string) string {
	t.Helper()
	rule := policy.Rule{ID: "budgeted", Actor: "*", Connections: []string{"*"}, Capabilities: []string{"*"}}
	if max > 0 {
		rule.Budget = &policy.RequestBudget{MaxRequests: max, Window: window}
	}
	return writeTestPolicy(t, policy.Policy{
		SchemaVersion: policy.SchemaVersion,
		Mode:          policy.ModeEnforcing,
		DefaultDeny:   true,
		Rules:         []policy.Rule{rule},
	})
}

type budgetFixture struct {
	key       []byte
	storePath string
	stateDir  string
	policy    string
	jwt       string
}

func newBudgetFixture(t *testing.T, max int, window string) budgetFixture {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key) //nolint:errcheck
	dir := t.TempDir()
	f := budgetFixture{key: key, storePath: filepath.Join(dir, "tokens.json"), stateDir: filepath.Join(dir, "state"), policy: budgetPolicy(t, max, window)}
	jwtStr, _, err := token.Mint(token.TokenSpec{
		Actor:        "budget-actor",
		Capabilities: []string{"openrouter.chat.completion"},
		TTL:          time.Hour,
		SigningKey:   key,
		StorePath:    f.storePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.jwt = jwtStr
	return f
}

// start runs a gateway on the fixture's state and policy; stop shuts it down
// and waits until it has flushed its counters.
func (f budgetFixture) start(t *testing.T, defaults ...policy.RequestBudget) (port int, stop func()) {
	t.Helper()
	port = freePort(t)
	srv, err := gateway.New(gateway.ServerOptions{
		Bind:           fmt.Sprintf("127.0.0.1:%d", port),
		SigningKey:     f.key,
		ApprovalsDir:   filepath.Dir(f.storePath) + "/approvals",
		TokenStorePath: f.storePath,
		Env:            budgetEnv(f.stateDir),
		PolicyPath:     f.policy,
		DefaultBudgets: defaults,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx); close(done) }()
	time.Sleep(100 * time.Millisecond)
	return port, func() { cancel(); <-done }
}

// TestHandler_Budget_DeniesOverLimit verifies that requests beyond the
// rule's budget are rejected with 429, a Retry-After and a value-free denial
// receipt, while requests within budget pass the gate.
func TestHandler_Budget_DeniesOverLimit(t *testing.T) {
	f := newBudgetFixture(t, 2, "1h")
	port, stop := f.start(t)
	defer stop()

	for i := 0; i < 2; i++ {
		resp := doGatewayRequest(t, port, f.jwt, "/api/openrouter/chat.completion", "{}")
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d: unexpected 429 within budget", i+1)
		}
	}

	resp := doGatewayRequest(t, port, f.jwt, "/api/openrouter/chat.completion", "{}")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 over budget, got %d", resp.StatusCode)
	}
	assertBudgetReceipt(t, resp, 2, "1h")
}

func assertBudgetReceipt(t *testing.T, resp *http.Response, limit int, window string) {
	t.Helper()
	ra, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil || ra < 1 || ra > 86400 {
		t.Errorf("Retry-After = %q, want whole seconds in 1..86400", resp.Header.Get("Retry-After"))
	}
	body, _ := io.ReadAll(resp.Body)
	var receipt budget.BudgetDenialReceipt
	if err := json.Unmarshal(body, &receipt); err != nil {
		t.Fatalf("denial receipt must be valid JSON: %v (body: %s)", err, body)
	}
	if receipt.ActorHMAC == "" || receipt.ActorHMAC == "budget-actor" || strings.Contains(string(body), "budget-actor") {
		t.Errorf("receipt must carry an HMAC'd actor and never the raw one: %s", body)
	}
	if receipt.Capability != "openrouter.chat.completion" || receipt.LimitType != "request_budget" {
		t.Errorf("receipt = %+v", receipt)
	}
	if receipt.Limit != limit || receipt.Window != window || receipt.RetryAfterSeconds != ra {
		t.Errorf("receipt limit/window/retry = %d/%q/%d, want %d/%q/%d", receipt.Limit, receipt.Window, receipt.RetryAfterSeconds, limit, window, ra)
	}
}

// TestHandler_Budget_SurvivesRestart records the budget's worth of requests,
// restarts the gateway on the same state, and requires the next one refused.
func TestHandler_Budget_SurvivesRestart(t *testing.T) {
	f := newBudgetFixture(t, 3, "1h")
	port, stop := f.start(t)
	for i := 0; i < 3; i++ {
		resp := doGatewayRequest(t, port, f.jwt, "/api/openrouter/chat.completion", "{}")
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d: 429 within budget", i+1)
		}
	}
	stop()

	port, stop = f.start(t)
	defer stop()
	resp := doGatewayRequest(t, port, f.jwt, "/api/openrouter/chat.completion", "{}")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("a restart must not reset the budget: got %d", resp.StatusCode)
	}
	assertBudgetReceipt(t, resp, 3, "1h")
}

// TestHandler_Budget_ConcurrentRequestsNeverOvershoot fires many requests at
// one actor and connection and requires exactly max to pass the gate.
func TestHandler_Budget_ConcurrentRequestsNeverOvershoot(t *testing.T) {
	const max, callers = 10, 60
	f := newBudgetFixture(t, max, "1h")
	port, stop := f.start(t)
	defer stop()

	var passed, refused atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resp := doGatewayRequest(t, port, f.jwt, "/api/openrouter/chat.completion", "{}")
			resp.Body.Close()
			if resp.StatusCode == http.StatusTooManyRequests {
				refused.Add(1)
			} else {
				passed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if passed.Load() != max || refused.Load() != callers-max {
		t.Fatalf("passed %d refused %d, want %d and %d", passed.Load(), refused.Load(), max, callers-max)
	}
}

// TestHandler_Budget_DefaultsApplyWhereNoRuleBudgetMatches checks the
// operator-wide default is enforced on the same persistent counter when the
// rule that allows the request sets no budget.
func TestHandler_Budget_DefaultsApplyWhereNoRuleBudgetMatches(t *testing.T) {
	f := newBudgetFixture(t, 0, "")
	port, stop := f.start(t, policy.RequestBudget{MaxRequests: 1, Window: "24h"})
	defer stop()
	resp := doGatewayRequest(t, port, f.jwt, "/api/openrouter/chat.completion", "{}")
	resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		t.Fatal("first request must pass")
	}
	resp = doGatewayRequest(t, port, f.jwt, "/api/openrouter/chat.completion", "{}")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("default budget not enforced: %d", resp.StatusCode)
	}
	assertBudgetReceipt(t, resp, 1, "24h")
}

// TestGatewayNew_BudgetStateInUseFails verifies a second gateway on the same
// state is refused rather than counting on its own.
func TestGatewayNew_BudgetStateInUseFails(t *testing.T) {
	defer gateway.SetBudgetOpenWait(100 * time.Millisecond)()
	f := newBudgetFixture(t, 1, "1h")
	_, stop := f.start(t)
	defer stop()
	_, err := gateway.New(gateway.ServerOptions{
		Bind: "127.0.0.1:0", SigningKey: f.key, TokenStorePath: f.storePath,
		Env: budgetEnv(f.stateDir), PolicyPath: f.policy,
	})
	if err == nil || !strings.Contains(err.Error(), "in use by another keylatch process") {
		t.Fatalf("want in-use error, got %v", err)
	}
}

// TestGatewayNew_InjectedCounter keeps the injection point for tests.
func TestGatewayNew_InjectedCounter(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key) //nolint:errcheck
	dir := t.TempDir()
	storePath := filepath.Join(dir, "tokens.json")
	jwtStr, _, err := token.Mint(token.TokenSpec{Actor: "budget-actor", Capabilities: []string{"openrouter.chat.completion"}, TTL: time.Hour, SigningKey: key, StorePath: storePath})
	if err != nil {
		t.Fatal(err)
	}
	counter, err := budget.Open(filepath.Join(dir, "b"), budget.Options{Retention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer counter.Close() //nolint:errcheck
	port := freePort(t)
	srv, err := gateway.New(gateway.ServerOptions{
		Bind: fmt.Sprintf("127.0.0.1:%d", port), SigningKey: key, ApprovalsDir: dir + "/approvals",
		TokenStorePath: storePath, Env: llmcontext.DefaultLookup, Budget: counter,
		DefaultBudgets: []policy.RequestBudget{{MaxRequests: 1, Window: "1h"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx) //nolint:errcheck
	time.Sleep(100 * time.Millisecond)
	doGatewayRequest(t, port, jwtStr, "/api/openrouter/chat.completion", "{}").Body.Close()
	resp := doGatewayRequest(t, port, jwtStr, "/api/openrouter/chat.completion", "{}")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("injected counter not used: %d", resp.StatusCode)
	}
}

// TestHandler_Budget_NilCounterPassesThrough verifies that a gateway without
// a configured budget applies no enforcement.
func TestHandler_Budget_NilCounterPassesThrough(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "tokens.json")

	jwtStr, _, err := token.Mint(token.TokenSpec{
		Actor:        "unbudgeted-actor",
		Capabilities: []string{"openrouter.chat.completion"},
		TTL:          1 * time.Hour,
		SigningKey:   key,
		StorePath:    storePath,
	})
	if err != nil {
		t.Fatal(err)
	}

	port, cancel := denyTestServer(t, key, storePath)
	defer cancel()

	for i := 0; i < 5; i++ {
		resp := doGatewayRequest(t, port, jwtStr, "/api/openrouter/chat.completion", "{}")
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d: 429 from a gateway with no budget configured", i+1)
		}
	}
}

// TestHandler_Budget_RuleBudgetReplacesDefaults checks that where a budgeted
// rule matches, only the rule's limit counts: the default of 1 per day is not
// added on top of the rule's 3 per hour.
func TestHandler_Budget_RuleBudgetReplacesDefaults(t *testing.T) {
	f := newBudgetFixture(t, 3, "1h")
	port, stop := f.start(t, policy.RequestBudget{MaxRequests: 1, Window: "24h"})
	defer stop()
	for i := 0; i < 3; i++ {
		resp := doGatewayRequest(t, port, f.jwt, "/api/openrouter/chat.completion", "{}")
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d: the default must not apply where the rule has a budget", i+1)
		}
	}
	resp := doGatewayRequest(t, port, f.jwt, "/api/openrouter/chat.completion", "{}")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rule budget not enforced: %d", resp.StatusCode)
	}
	assertBudgetReceipt(t, resp, 3, "1h")
}

// TestGatewayNew_RestartWaitsForTheOldGateway starts a second gateway on the
// same state while the first is still shutting down; it must come up once the
// first lets go, not fail.
func TestGatewayNew_RestartWaitsForTheOldGateway(t *testing.T) {
	f := newBudgetFixture(t, 1, "1h")
	_, stopOld := f.start(t)
	go func() {
		time.Sleep(300 * time.Millisecond)
		stopOld()
	}()
	_, stopNew := f.start(t)
	stopNew()
}

// TestGatewayStop_ReleasesBudgetsOfAServerThatNeverServed covers a gateway
// that was built and then abandoned before Serve.
func TestGatewayStop_ReleasesBudgetsOfAServerThatNeverServed(t *testing.T) {
	defer gateway.SetBudgetOpenWait(50 * time.Millisecond)()
	f := newBudgetFixture(t, 1, "1h")
	opts := gateway.ServerOptions{
		Bind: "127.0.0.1:0", SigningKey: f.key, TokenStorePath: f.storePath,
		Env: budgetEnv(f.stateDir), PolicyPath: f.policy,
	}
	srv, err := gateway.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
	srv, err = gateway.New(opts)
	if err != nil {
		t.Fatalf("budgets were not released: %v", err)
	}
	_ = srv.Stop()
}
