package onboarding

import (
	"context"
	"errors"
)

// Mark is how a progress line starts on screen.
type Mark string

// The progress marks.
const (
	MarkOK      Mark = "ok"
	MarkWorking Mark = "..."
	MarkFailed  Mark = "!!"
)

// Asker puts a question to the person. Callers implement it with a terminal.
type Asker interface {
	// Ask offers choices (or none, for free text) and returns the answer.
	Ask(ctx context.Context, prompt string, choices []string) (string, error)
	// Secret reads a value that is not echoed.
	Secret(ctx context.Context, prompt string) (string, error)
}

// Screen is what the engine shows and asks. It does the terminal I/O so the engine
// does none.
type Screen interface {
	Asker
	Progress(m Mark, line string)
}

// Check is one thing that must hold before the path works.
type Check struct {
	ID string
	// OK is the line shown when the check passes.
	OK string
	// Working is the line shown while Fix runs. Empty shows none.
	Working string
	// Test returns nil when the check passes, else a *NextStepError.
	Test func(context.Context) error
	// Fix repairs the check, asking the person only what it needs. Nil means
	// the person must act.
	Fix func(context.Context, Asker) error
}

// Plan is everything one path checks and proves.
type Plan struct {
	Path   Path
	Checks []Check
	// Prove holds real requests. Their Fix is never called.
	Prove []Check
}

// The outcomes of a run.
const (
	StateFinished = "finished"
	StateSaved    = "saved"
	StateFailed   = "failed"
)

// Outcome is how a run ended.
type Outcome struct {
	// State is StateFinished, StateSaved or StateFailed.
	State string
	// Failed is the first failure, if any.
	Failed *NextStepError
}

// Run tests each check, fixes the ones that fail and tests them again, then
// runs the proofs. It is finished only when every proof passed and there is at
// least one; with everything fixed but a failed or absent proof it is saved.
func Run(ctx context.Context, p Plan, ui Screen) Outcome { return run(ctx, p, ui, true) }

// Diagnose runs the same plan as Run but never fixes anything.
func Diagnose(ctx context.Context, p Plan, ui Screen) Outcome { return run(ctx, p, ui, false) }

func run(ctx context.Context, p Plan, ui Screen, fix bool) Outcome {
	for _, c := range p.Checks {
		if err := step(ctx, c, ui, fix); err != nil {
			return failed(ui, StateFailed, err)
		}
	}
	for _, c := range p.Prove {
		c.Fix = nil
		if err := step(ctx, c, ui, false); err != nil {
			return failed(ui, StateSaved, err)
		}
	}
	if len(p.Prove) == 0 {
		return Outcome{State: StateSaved}
	}
	return Outcome{State: StateFinished}
}

func step(ctx context.Context, c Check, ui Screen, fix bool) error {
	err := attempt(ctx, c.Test)
	if err == nil {
		progress(ui, MarkOK, c.OK)
		return nil
	}
	// A check that could not be made is not a check that failed: fixing it
	// would ask the person for what is already there.
	if !fix || c.Fix == nil || errors.Is(err, ErrCancelled) || errors.Is(err, ErrCannotCheck) {
		return err
	}
	progress(ui, MarkWorking, c.Working)
	if ferr := attempt(ctx, func(ctx context.Context) error { return c.Fix(ctx, ui) }); ferr != nil {
		return ferr
	}
	if err := attempt(ctx, c.Test); err != nil {
		return err
	}
	progress(ui, MarkOK, c.OK)
	return nil
}

// progress shows a line unless the check has nothing to say.
func progress(ui Screen, m Mark, line string) {
	if line != "" {
		ui.Progress(m, line)
	}
}

// attempt runs f and returns nil or a *NextStepError. A stopped context ends
// the run as cancelled; an error outside the catalogue becomes the generic
// failure, so its text never reaches the screen.
func attempt(ctx context.Context, f func(context.Context) error) error {
	if ctx.Err() != nil {
		return ErrCancelled
	}
	err := f(ctx)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ErrCancelled
	}
	var n *NextStepError
	if errors.As(err, &n) {
		return n
	}
	return ErrCheckFailed.With(err)
}

func failed(ui Screen, state string, err error) Outcome {
	var n *NextStepError
	errors.As(err, &n)
	ui.Progress(MarkFailed, n.Message)
	return Outcome{State: state, Failed: n}
}
