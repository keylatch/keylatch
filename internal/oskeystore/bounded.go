package oskeystore

import (
	"context"
	"slices"
)

// bounded runs a platform call that cannot be cancelled (it may sit on a prompt) and
// returns when it finishes or ctx ends. A result that arrives after ctx ended goes to discard.
func bounded[T any](ctx context.Context, call func() (T, error), discard func(T)) (T, error) {
	return boundedStart(ctx, call, discard, nil)
}

// boundedStart is bounded that sets *started once the goroutine exists, so the caller knows whether it must clean up.
func boundedStart[T any](ctx context.Context, call func() (T, error), discard func(T), started *bool) (T, error) {
	var none T
	if err := ctx.Err(); err != nil {
		return none, err
	}
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	if started != nil {
		*started = true
	}
	go func() {
		v, err := call()
		done <- result{v, err}
	}()
	select {
	case r := <-done:
		return r.v, r.err
	case <-ctx.Done():
		go func() { discard((<-done).v) }()
		return none, ctx.Err()
	}
}

// boundedOwning is bounded for a call that reads a secret: the goroutine owns a copy it zeroes, so the caller may zero input at once.
func boundedOwning[T any](ctx context.Context, input []byte, call func(owned []byte) (T, error), discard func(T)) (T, error) {
	owned := slices.Clone(input)
	started := false
	v, err := boundedStart(ctx, func() (T, error) {
		defer zero(owned)
		return call(owned)
	}, discard, &started)
	if !started {
		zero(owned)
	}
	return v, err
}
