package oskeystore

import "context"

// bounded runs a platform call that cannot be cancelled (it may sit on a prompt) and
// returns when it finishes or ctx ends. A result that arrives after ctx ended goes to discard.
func bounded[T any](ctx context.Context, call func() (T, error), discard func(T)) (T, error) {
	var none T
	if err := ctx.Err(); err != nil {
		return none, err
	}
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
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
