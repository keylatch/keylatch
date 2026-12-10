package onboarding

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type fakeUI struct {
	lines    []string
	asks     int
	secrets  int
	answer   string
	askErr   error
	progress []Mark
}

func (u *fakeUI) Progress(m Mark, line string) {
	u.progress = append(u.progress, m)
	u.lines = append(u.lines, string(m)+" "+line)
}

func (u *fakeUI) Ask(context.Context, string, []string) (string, error) {
	u.asks++
	return u.answer, u.askErr
}

func (u *fakeUI) Secret(context.Context, string) (string, error) {
	u.secrets++
	return "hidden", u.askErr
}

// check returns a check that records its calls in log and fails until fixed.
func check(id string, log *[]string, broken bool, fix bool) Check {
	fixed := !broken
	c := Check{ID: id, OK: id + " ready", Working: "fixing " + id, Test: func(context.Context) error {
		*log = append(*log, "test "+id)
		if !fixed {
			return ErrGatewayNotRunning
		}
		return nil
	}}
	if fix {
		c.Fix = func(_ context.Context, a Asker) error {
			*log = append(*log, "fix "+id)
			fixed = true
			return nil
		}
	}
	return c
}

func TestRunChecksFixesThenChecksAgain(t *testing.T) {
	var log []string
	ui := &fakeUI{}
	out := Run(context.Background(), Plan{Checks: []Check{check("a", &log, false, true), check("b", &log, true, true)}, Prove: []Check{check("p", &log, false, false)}}, ui)
	if out.State != StateFinished || out.Failed != nil {
		t.Fatalf("outcome = %+v", out)
	}
	if got, want := strings.Join(log, ","), "test a,test b,fix b,test b,test p"; got != want {
		t.Fatalf("order = %s, want %s", got, want)
	}
	want := []Mark{MarkOK, MarkWorking, MarkOK, MarkOK}
	if fmt.Sprint(ui.progress) != fmt.Sprint(want) {
		t.Fatalf("progress = %v", ui.progress)
	}
}

func TestNoProofMeansSaved(t *testing.T) {
	var log []string
	out := Run(context.Background(), Plan{Checks: []Check{check("a", &log, true, true)}}, &fakeUI{})
	if out.State != StateSaved || out.Failed != nil {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestFailedProofMeansSavedWithTheFailure(t *testing.T) {
	proof := Check{ID: "p", OK: "worked", Test: func(context.Context) error { return ErrTryFailed }}
	ui := &fakeUI{}
	out := Run(context.Background(), Plan{Prove: []Check{proof}}, ui)
	if out.State != StateSaved || !errors.Is(out.Failed, ErrTryFailed) {
		t.Fatalf("outcome = %+v", out)
	}
	if got := ui.lines[len(ui.lines)-1]; got != "!! "+ErrTryFailed.Message {
		t.Fatalf("last line = %q", got)
	}
}

func TestProofFixIsNeverCalled(t *testing.T) {
	called := false
	proof := Check{ID: "p", OK: "worked",
		Test: func(context.Context) error { return ErrTryFailed },
		Fix:  func(context.Context, Asker) error { called = true; return nil }}
	Run(context.Background(), Plan{Prove: []Check{proof}}, &fakeUI{})
	if called {
		t.Fatal("a proof was fixed")
	}
}

func TestDiagnoseNeverFixes(t *testing.T) {
	var log []string
	out := Diagnose(context.Background(), Plan{Checks: []Check{check("a", &log, true, true)}, Prove: []Check{check("p", &log, false, false)}}, &fakeUI{})
	if out.State != StateFailed || !errors.Is(out.Failed, ErrGatewayNotRunning) {
		t.Fatalf("outcome = %+v", out)
	}
	if got := strings.Join(log, ","); got != "test a" {
		t.Fatalf("calls = %s", got)
	}
}

func TestDiagnoseFinishesWhenAllPass(t *testing.T) {
	var log []string
	out := Diagnose(context.Background(), Plan{Checks: []Check{check("a", &log, false, true)}, Prove: []Check{check("p", &log, false, false)}}, &fakeUI{})
	if out.State != StateFinished {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestOnlyTheFirstFailureIsReported(t *testing.T) {
	var log []string
	b := check("b", &log, true, false)
	b.Test = func(context.Context) error { return ErrVaultLocked }
	ui := &fakeUI{}
	out := Run(context.Background(), Plan{Checks: []Check{check("a", &log, true, false), b}}, ui)
	if out.State != StateFailed || !errors.Is(out.Failed, ErrGatewayNotRunning) {
		t.Fatalf("outcome = %+v", out)
	}
	if len(ui.lines) != 1 || strings.Contains(strings.Join(log, ","), "b") {
		t.Fatalf("lines = %v, log = %v", ui.lines, log)
	}
}

func TestFailedFixAndFailedRecheckStop(t *testing.T) {
	failFix := Check{ID: "a", OK: "a", Test: func(context.Context) error { return ErrVaultLocked },
		Fix: func(context.Context, Asker) error { return ErrVaultNotFound }}
	if out := Run(context.Background(), Plan{Checks: []Check{failFix}}, &fakeUI{}); !errors.Is(out.Failed, ErrVaultNotFound) {
		t.Fatalf("fix failure: %+v", out)
	}
	noEffect := Check{ID: "a", OK: "a", Test: func(context.Context) error { return ErrVaultLocked },
		Fix: func(context.Context, Asker) error { return nil }}
	if out := Run(context.Background(), Plan{Checks: []Check{noEffect}}, &fakeUI{}); out.State != StateFailed || !errors.Is(out.Failed, ErrVaultLocked) {
		t.Fatalf("recheck failure: %+v", out)
	}
}

func TestFixCanAskThePerson(t *testing.T) {
	ok := false
	c := Check{ID: "a", OK: "a",
		Test: func(context.Context) error {
			if ok {
				return nil
			}
			return ErrKeyRequired
		},
		Fix: func(ctx context.Context, a Asker) error {
			if _, err := a.Ask(ctx, "Which?", []string{"1", "2"}); err != nil {
				return err
			}
			_, err := a.Secret(ctx, "Token:")
			ok = err == nil
			return err
		}}
	ui := &fakeUI{}
	if out := Run(context.Background(), Plan{Checks: []Check{c}}, ui); out.State != StateSaved {
		t.Fatalf("outcome = %+v", out)
	}
	if ui.asks != 1 || ui.secrets != 1 {
		t.Fatalf("asks = %d, secrets = %d", ui.asks, ui.secrets)
	}
}

func TestCancelledRunStopsBeforeTheNextCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var log []string
	first := Check{ID: "a", OK: "a", Test: func(context.Context) error { cancel(); return nil }}
	out := Run(ctx, Plan{Checks: []Check{first, check("b", &log, false, true)}}, &fakeUI{})
	if out.State != StateFailed || !errors.Is(out.Failed, ErrCancelled) || len(log) != 0 {
		t.Fatalf("outcome = %+v, log = %v", out, log)
	}
}

func TestCancelDuringATestIsCancelledNotAFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := Check{ID: "a", OK: "a",
		Test: func(context.Context) error { cancel(); return errors.New("context canceled") },
		Fix:  func(context.Context, Asker) error { t.Error("fixed after cancel"); return nil }}
	if out := Run(ctx, Plan{Checks: []Check{c}}, &fakeUI{}); !errors.Is(out.Failed, ErrCancelled) {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestRawErrorTextNeverReachesTheScreen(t *testing.T) {
	secret := "token sk_live_123 rejected by https://internal.example"
	c := Check{ID: "a", OK: "a", Test: func(context.Context) error { return errors.New(secret) }}
	ui := &fakeUI{}
	out := Run(context.Background(), Plan{Checks: []Check{c}}, ui)
	if !errors.Is(out.Failed, ErrCheckFailed) {
		t.Fatalf("outcome = %+v", out)
	}
	if strings.Contains(strings.Join(ui.lines, "\n"), "sk_live") {
		t.Fatalf("raw text on screen: %v", ui.lines)
	}
	if got := out.Failed.Public(); strings.Contains(got.Message+got.Next, "sk_live") {
		t.Fatalf("raw text in public form: %+v", got)
	}
	var wrapped *NextStepError
	if !errors.As(out.Failed, &wrapped) || wrapped.Cause == nil {
		t.Fatal("the cause is kept for logs")
	}
}

func TestWrappedCatalogueErrorKeepsItsNextStep(t *testing.T) {
	c := Check{ID: "a", OK: "a", Test: func(context.Context) error { return fmt.Errorf("probe: %w", ErrVaultLocked) }}
	out := Run(context.Background(), Plan{Checks: []Check{c}}, &fakeUI{})
	if next, _ := NextOf(out.Failed); next != ErrVaultLocked.Next {
		t.Fatalf("next = %q", next)
	}
}

func TestACheckWithNoSuccessLineShowsNothing(t *testing.T) {
	var log []string
	quiet := check("q", &log, true, true)
	quiet.OK, quiet.Working = "", ""
	ui := &fakeUI{}
	out := Run(context.Background(), Plan{Checks: []Check{quiet}, Prove: []Check{check("p", &log, false, false)}}, ui)
	if out.State != StateFinished {
		t.Fatalf("outcome = %+v", out)
	}
	if got := strings.Join(ui.lines, ","); got != "ok p ready" {
		t.Fatalf("lines = %s", got)
	}
}

func TestACheckThatCannotBeMadeIsNotFixed(t *testing.T) {
	var log []string
	c := check("a", &log, true, true)
	c.Test = func(context.Context) error { return ErrCannotCheck }
	out := Run(context.Background(), Plan{Checks: []Check{c}}, &fakeUI{})
	if out.State != StateFailed || !errors.Is(out.Failed, ErrCannotCheck) {
		t.Fatalf("outcome = %+v", out)
	}
	for _, l := range log {
		if strings.HasPrefix(l, "fix") {
			t.Fatalf("fixed a check that could not be made: %v", log)
		}
	}
}

func TestTheWorkingLineIsTheChecksOwn(t *testing.T) {
	var log []string
	ui := &fakeUI{}
	Run(context.Background(), Plan{Checks: []Check{check("a", &log, true, true)}}, ui)
	if got := strings.Join(ui.lines, ","); got != "... fixing a,ok a ready" {
		t.Fatalf("lines = %s", got)
	}
}
