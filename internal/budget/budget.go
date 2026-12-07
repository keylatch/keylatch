// Package budget limits how many requests an actor may make through a
// connection in a sliding window, and keeps the count across restarts.
package budget

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrBudgetExceeded is returned when a request would pass a limit.
var ErrBudgetExceeded = errors.New("budget: request limit exceeded")

// Key identifies what a limit is counted for: one actor using one connection
// under one rule. Rule is the id of the policy rule that carries the limit, or
// a name the operator-wide defaults use.
type Key struct {
	Actor      string
	Connection string
	Rule       string
}

// Limit allows Max requests in any sliding window of Window.
type Limit struct {
	Key    Key
	Max    int
	Window time.Duration
}

// ExceededError says which limit a request passed and how long until a slot
// frees. It matches ErrBudgetExceeded.
type ExceededError struct {
	Limit Limit
	// RetryAfter is when the oldest counted request leaves the window,
	// rounded up to whole seconds and never below one second.
	RetryAfter time.Duration
}

func (e *ExceededError) Error() string {
	return fmt.Sprintf("budget: %d requests per %s exceeded; retry in %s", e.Limit.Max, e.Limit.Window, e.RetryAfter)
}

// Is makes errors.Is(err, ErrBudgetExceeded) true.
func (e *ExceededError) Is(target error) bool { return target == ErrBudgetExceeded }

// BudgetCounter is what the gateway asks before it serves a request.
type BudgetCounter interface {
	// CheckAndRecord counts one request against every limit, all or none: when
	// any limit is full it records nothing and returns an *ExceededError.
	// Concurrent calls never let more than Max requests through a window.
	CheckAndRecord(ctx context.Context, limits ...Limit) error
}

// BudgetDenialReceipt is the value-free receipt returned on budget denial.
// actor_hmac is the HMAC of the actor under HashActor's key, never the raw ID.
type BudgetDenialReceipt struct {
	ActorHMAC         string `json:"actor_hmac"`
	Capability        string `json:"capability"`
	LimitType         string `json:"limit_type"`
	Limit             int    `json:"limit"`
	Window            string `json:"window"`
	RetryAfterSeconds int    `json:"retry_after_seconds"`
}
