package onboarding

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"testing"
)

//go:embed budget.json
var budgetJSON []byte

// row is the most a person may be asked on one path.
type row struct {
	Commands       int            `json:"commands"`
	Decisions      int            `json:"decisions"`
	FileEdits      int            `json:"file_edits"`
	BrowserPresses int            `json:"browser_presses"`
	HiddenPastes   map[string]int `json:"hidden_pastes"`
}

// The same for every path: one command, at most three decisions, no file to
// edit, and at most two presses in the browser, which are counted apart.
const (
	maxCommands       = 1
	maxDecisions      = 3
	maxFileEdits      = 0
	maxBrowserPresses = 2
)

func loadBudget(t *testing.T) map[Path]row {
	t.Helper()
	var doc struct {
		Paths map[Path]row `json:"paths"`
	}
	dec := json.NewDecoder(bytes.NewReader(budgetJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc.Paths
}

// usage runs the plan on a screen that answers and counts every question.
func usage(p Plan) (decisions, pastes int) {
	ui := &fakeUI{}
	Run(context.Background(), p, ui)
	return ui.asks, ui.secrets
}

// checkBudget returns what a plan asks beyond the budget of its path and vault.
func checkBudget(t *testing.T, p Plan, vault string) []string {
	t.Helper()
	b, ok := loadBudget(t)[p.Path]
	if !ok {
		return []string{"no budget row for path " + string(p.Path)}
	}
	var over []string
	decisions, pastes := usage(p)
	if decisions > b.Decisions {
		over = append(over, "decisions")
	}
	if pastes > b.HiddenPastes[vault] {
		over = append(over, "hidden pastes")
	}
	return over
}

func TestBudgetRowsStayWithinTheCeilings(t *testing.T) {
	rows := loadBudget(t)
	if len(rows) == 0 {
		t.Fatal("no budget rows")
	}
	for p, r := range rows {
		if r.Commands != maxCommands || r.Decisions > maxDecisions || r.FileEdits != maxFileEdits || r.BrowserPresses > maxBrowserPresses {
			t.Errorf("%s: %+v is over the ceilings", p, r)
		}
		for vault, n := range r.HiddenPastes {
			if n < 0 {
				t.Errorf("%s/%s: %d hidden pastes", p, vault, n)
			}
		}
	}
}

// questions is a fixing check that asks n questions and pastes m secrets.
func questions(n, m int) Plan {
	done := false
	return Plan{Path: PathDocker, Checks: []Check{{
		ID: "ask", OK: "asked",
		Test: func(context.Context) error {
			if done {
				return nil
			}
			return ErrKeyRequired
		},
		Fix: func(ctx context.Context, a Asker) error {
			for range n {
				if _, err := a.Ask(ctx, "Choose", nil); err != nil {
					return err
				}
			}
			for range m {
				if _, err := a.Secret(ctx, "Paste"); err != nil {
					return err
				}
			}
			done = true
			return nil
		},
	}}}
}

func TestBudgetAcceptsThePathsOwnQuestions(t *testing.T) {
	if over := checkBudget(t, questions(3, 2), "1password"); len(over) != 0 {
		t.Fatalf("over budget: %v", over)
	}
	if over := checkBudget(t, questions(3, 4), "bitwarden"); len(over) != 0 {
		t.Fatalf("over budget: %v", over)
	}
}

func TestBudgetFailsWhenAQuestionIsAdded(t *testing.T) {
	if over := checkBudget(t, questions(4, 2), "1password"); len(over) != 1 || over[0] != "decisions" {
		t.Fatalf("over = %v", over)
	}
	if over := checkBudget(t, questions(3, 3), "1password"); len(over) != 1 || over[0] != "hidden pastes" {
		t.Fatalf("over = %v", over)
	}
	if over := checkBudget(t, questions(0, 1), "other"); len(over) != 1 {
		t.Fatalf("a vault without a row allows no paste: %v", over)
	}
}

func TestBudgetNeedsARowPerPath(t *testing.T) {
	p := questions(0, 0)
	p.Path = "elsewhere"
	if over := checkBudget(t, p, ""); len(over) != 1 {
		t.Fatalf("over = %v", over)
	}
}

func TestGitHubAsksNothingAndNeedsTwoPresses(t *testing.T) {
	r, ok := loadBudget(t)[PathGitHub]
	if !ok {
		t.Fatal("no budget row for github")
	}
	if r.Decisions != 0 || r.BrowserPresses != 2 || len(r.HiddenPastes) != 0 {
		t.Fatalf("github row = %+v", r)
	}
}

func TestVMAsksTwoDecisionsAndNoPaste(t *testing.T) {
	r, ok := loadBudget(t)[PathVM]
	if !ok {
		t.Fatal("no budget row for vm")
	}
	if r.Decisions != 2 || r.BrowserPresses != 0 || len(r.HiddenPastes) != 0 {
		t.Fatalf("vm row = %+v", r)
	}
}

func TestSandboxAsksTheRepositoryAndOneApproval(t *testing.T) {
	r, ok := loadBudget(t)[PathSBX]
	if !ok {
		t.Fatal("no budget row for sbx")
	}
	if r.Decisions != 2 || r.BrowserPresses != 0 || len(r.HiddenPastes) != 0 {
		t.Fatalf("sbx row = %+v", r)
	}
}
