package gateway

import (
	"errors"
	"fmt"
	"io"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/budget"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
)

// defaultBudgetRulePrefix names the operator-wide limits in the counter, apart
// from any policy rule id.
const defaultBudgetRulePrefix = "default/"

// budgetWindows are the windows of every limit the gateway can apply: those of
// the policy's rules and of the operator-wide defaults.
func budgetWindows(p *policy.Policy, defaults []policy.RequestBudget) ([]time.Duration, error) {
	var out []time.Duration
	add := func(what string, b policy.RequestBudget) error {
		if err := b.Validate(); err != nil {
			return fmt.Errorf("gateway: %s: %w", what, err)
		}
		w, _ := b.WindowDuration()
		out = append(out, w)
		return nil
	}
	for i, b := range defaults {
		if err := add(fmt.Sprintf("default budget %d", i), b); err != nil {
			return nil, err
		}
	}
	if p != nil {
		for _, r := range p.Rules {
			if r.Budget == nil {
				continue
			}
			if err := add("rule "+r.ID+" budget", *r.Budget); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// openBudget returns the counter the gateway enforces budgets with: the one
// injected in opts, or the persistent one kept under the gateway state of
// opts.Env. It is nil when no budget applies, and the closer is nil when the
// gateway does not own the counter.
//
// A counter that cannot be opened fails startup: a gateway that ignored its
// budgets would let every request through.
func openBudget(opts ServerOptions, p *policy.Policy) (budget.BudgetCounter, io.Closer, error) {
	windows, err := budgetWindows(p, opts.DefaultBudgets)
	if err != nil {
		return nil, nil, err
	}
	if opts.Budget != nil || len(windows) == 0 {
		return opts.Budget, nil, nil
	}
	env := opts.Env
	if env == nil {
		env = llmcontext.DefaultLookup
	}
	c, err := openCounter(paths.GatewayBudgets(env), budget.Options{
		Retention: slicesMax(windows),
		Key:       budget.DeriveCounterKey(opts.SigningKey),
		Logf:      log.Printf,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("gateway: %w", err)
	}
	return c, c, nil
}

// budgetOpenWait is how long a gateway waits for the previous one on the same
// state to let go of its counters: a restart starts the new gateway while the
// old one is still draining its last requests.
var budgetOpenWait = 5 * time.Second

func openCounter(dir string, opts budget.Options) (*budget.Counter, error) {
	deadline := time.Now().Add(budgetOpenWait)
	for {
		c, err := budget.Open(dir, opts)
		if err == nil || !errors.Is(err, budget.ErrInUse) || !time.Now().Before(deadline) {
			return c, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func slicesMax(ds []time.Duration) time.Duration {
	var m time.Duration
	for _, d := range ds {
		m = max(m, d)
	}
	return m
}

// budgetLimits are the limits one request counts against. A budget on the
// rule that allowed the request applies, per actor and connection, and
// replaces the operator-wide defaults for that actor and connection. Where no
// budgeted rule matched, each default applies per actor across connections.
func (s *Server) budgetLimits(actor, connection string, d enforce.Decision) []budget.Limit {
	if d.Budget != nil && d.RuleID != "" {
		if w, err := d.Budget.WindowDuration(); err == nil {
			return []budget.Limit{{
				Key: budget.Key{Actor: actor, Connection: connection, Rule: d.RuleID},
				Max: d.Budget.MaxRequests, Window: w,
			}}
		}
	}
	var limits []budget.Limit
	for _, b := range s.opts.DefaultBudgets {
		if w, err := b.WindowDuration(); err == nil {
			limits = append(limits, budget.Limit{
				Key: budget.Key{Actor: actor, Rule: defaultBudgetRulePrefix + b.Window},
				Max: b.MaxRequests, Window: w,
			})
		}
	}
	return limits
}

// windowString writes a window the way a policy does: "1h", not "1h0m0s".
func windowString(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	return strings.TrimSuffix(s, "0m")
}

func retryAfterHeader(d time.Duration) string {
	return strconv.FormatInt(int64((d+time.Second-1)/time.Second), 10)
}
