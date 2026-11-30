package winprompt

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"time"
)

// Prompter shows a password prompt and returns what was typed.
type Prompter interface {
	Prompt(ctx context.Context, account, text string) ([]byte, error)
}

// Fallback asks Primary and, only when UseSecondary says its error is one of the
// known ways it cannot run in this context, asks Secondary. Any other result,
// a cancel included, is final.
type Fallback struct {
	Primary, Secondary Prompter
	UseSecondary       func(error) bool
}

// Prompt implements Prompter.
func (f Fallback) Prompt(ctx context.Context, account, text string) ([]byte, error) {
	pw, err := f.Primary.Prompt(ctx, account, text)
	if err != nil && f.UseSecondary != nil && f.UseSecondary(err) {
		return f.Secondary.Prompt(ctx, account, text)
	}
	return pw, err
}

// Run is the prompt program: it connects to the helper's pipe, reads what to
// ask, shows the prompt and sends back the password or why there is none.
func Run(dial func() (net.Conn, error), p Prompter) error {
	conn, err := dial()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	raw, err := readLine(conn)
	if err != nil {
		return err
	}
	var f frame
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	timeout := time.Duration(f.Seconds) * time.Second
	if timeout <= 0 || timeout > DefaultTimeout {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	pw, perr := p.Prompt(ctx, f.Account, f.Text)
	defer clear(pw)
	rep := reply{Password: pw}
	switch {
	case perr == nil:
	case errors.Is(perr, ErrCancelled):
		rep.Error = "cancelled"
	case errors.Is(perr, context.DeadlineExceeded), errors.Is(perr, ErrTimeout):
		rep.Error = "timeout"
	default:
		rep.Error = perr.Error()
	}
	line, err := json.Marshal(rep) //nolint:gosec // G117: the password is the reply to the prompt, sent over the pipe the service owns
	defer clear(line)
	if err != nil {
		return err
	}
	_, err = conn.Write(append(line, '\n'))
	return err
}
