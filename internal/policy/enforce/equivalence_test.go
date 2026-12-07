package enforce

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
)

// equivalence.golden records what Decide answered for every policy fixture,
// caller kind, scenario, connection, command and unit when runtimes and
// delivery tiers were separate lists. It was recorded from that engine and is
// never rewritten. This test asks the current engine the same questions, with
// the request each scenario sends now, and requires every difference to be
// listed in changed-decisions.golden with its old decision, new decision and
// reason. A difference that is not listed fails the test, and so does a
// widening that no scenario explains.

const (
	equivalenceGolden = "testdata/equivalence.golden"
	changedGolden     = "testdata/changed-decisions.golden"
)

var updateChangedDecisions = flag.Bool("update-changed-decisions", false, "rewrite the changed-decisions golden")

// equivalenceCase is one way a caller asks. oldRuntime and oldTier are what the
// request carried before the lists merged (the old names are not repeated here:
// "none" stands for a request without one); runtime is what it carries now.
// approval says whether the golden records the approval of the cell, which a
// request that named a delivery tier had resolved.
type equivalenceCase struct {
	label      string
	hadRuntime bool // the old request named a runtime
	runtime    string
	approval   bool
}

var equivalenceCases = []equivalenceCase{
	{"none", false, "", false},
	// The daemon sent no runtime with the gateway or placeholder delivery tier
	// when the command line named none; it now evaluates the mode it selects.
	{"daemon-gateway-default", false, "gateway", true},
	{"daemon-placeholder-default", false, "placeholder", true},
	// call and the MCP proxy asked with no runtime; they now ask as gateway.
	{"call-gateway", false, "gateway", false},
	{"gateway", true, "gateway", true},
	{"gateway-untiered", true, "gateway", false},
	{"minted-untiered", true, "minted", false},
	{"placeholder", true, "placeholder", true},
	{"placeholder-untiered", true, "placeholder", false},
	{"adapter", true, "adapter", true},
	{"contained", true, "contained", true},
	{"contained-untiered", true, "contained", false},
	{"raw", true, "raw", true},
}

type equivalenceCell struct {
	Allow            bool     `json:"allow"`
	ApprovalRequired bool     `json:"approval_required,omitempty"`
	Why              string   `json:"why"`
	Cause            string   `json:"cause,omitempty"`
	Source           string   `json:"source"`
	Approval         string   `json:"approval,omitempty"`
	MaxTTL           string   `json:"max_ttl,omitempty"`
	Pinned           bool     `json:"pinned,omitempty"`
	MaxRequests      int      `json:"max_requests,omitempty"`
	Hosts            []string `json:"hosts,omitempty"`
	Egress           []string `json:"egress,omitempty"`
	FSRead           []string `json:"fs_read,omitempty"`
	FSWrite          []string `json:"fs_write,omitempty"`
	FSDeny           []string `json:"fs_deny,omitempty"`
}

// reasonKind names the reason of a denial without its wording, which changes
// with the vocabulary. A denial by a caller rule (runtime, executable, unit,
// capability or pinned command) is one kind: which of several failing checks
// is reported first is not part of the decision.
func reasonKind(d Decision) string {
	if d.Allow {
		return "allow"
	}
	for _, k := range []struct{ contains, kind string }{
		{"has no callers.", "no-entry"},
		{" denies ", "denied"},
		{"no policy for", "no-policy"},
		{"cannot be read", "unreadable"},
	} {
		if strings.Contains(d.Reason, k.contains) {
			return k.kind
		}
	}
	return "rule"
}

func projectCell(d Decision, c equivalenceCase) equivalenceCell {
	cell := equivalenceCell{
		Allow: d.Allow, ApprovalRequired: d.ApprovalRequired, Why: reasonKind(d), Source: d.Source,
		MaxTTL: d.MaxTTL.String(), Pinned: d.Pinned, MaxRequests: d.MaxRequests, Hosts: d.Hosts,
		Egress: d.EgressAllow, FSRead: d.FSRead, FSWrite: d.FSWrite, FSDeny: d.FSDeny,
	}
	if d.MaxTTL == 0 {
		cell.MaxTTL = ""
	}
	if c.approval {
		cell.Approval = d.Approval
	}
	if d.Cause == connpolicy.CauseCaller {
		cell.Cause = string(d.Cause)
	}
	return cell
}

func loadEquivalenceFixtures(t *testing.T) map[string]connpolicy.Document {
	t.Helper()
	out := map[string]connpolicy.Document{}
	for _, dir := range []string{"../connpolicy/testdata/equivalence", "../../../examples/policy.d"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no fixtures in %s: %v", dir, err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := connpolicy.Parse(b)
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			out[filepath.Base(dir)+"/"+strings.TrimSuffix(filepath.Base(f), ".json")] = doc
		}
	}
	return out
}

func equivalenceCells(t *testing.T) (map[string]equivalenceCell, map[string]equivalenceCase) {
	t.Helper()
	docs := loadEquivalenceFixtures(t)
	cells := map[string]equivalenceCell{}
	cases := map[string]equivalenceCase{}
	kinds := []callerkind.Kind{callerkind.Agent, callerkind.Host, callerkind.Service, callerkind.Human, callerkind.Machine}
	commands := map[string][]string{"no-command": nil, "echo-one": {"echo", "one"}, "echo-many": {"echo", "a", "b"}, "other": {"other-program"}}
	units := []string{"", "deploy.service", "other.service"}
	for name, doc := range docs {
		dir := t.TempDir()
		if err := (connpolicy.Store{Dir: dir}).Replace(map[string]connpolicy.Document{doc.Connection: doc}); err != nil {
			t.Fatal(err)
		}
		e := &Enforcer{PolicyPath: filepath.Join(dir, "policy.json"), PolicyDir: dir}
		connections := []string{doc.Connection, "unlisted-connection"}
		if doc.Connection == connpolicy.Fallback {
			connections = []string{"probe"}
		}
		useCommands := len(doc.Commands) > 0
		for _, conn := range connections {
			for _, kind := range kinds {
				for _, unit := range units {
					if kind != callerkind.Service && unit != "" {
						continue
					}
					for cmdName, argv := range commands {
						if !useCommands && cmdName != "no-command" {
							continue
						}
						for _, c := range equivalenceCases {
							d := e.Decide(context.Background(), Request{
								Connection: conn, Runtime: c.runtime, Caller: kind, Unit: unit, Command: argv,
							})
							key := strings.Join([]string{name, conn, string(kind), "unit=" + unit, cmdName, c.label}, " ")
							cells[key] = projectCell(d, c)
							cases[key] = c
						}
					}
				}
			}
		}
	}
	return cells, cases
}

func readLines(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), " => ")
		if !ok {
			t.Fatalf("malformed golden line %q", sc.Text())
		}
		out[k] = v
	}
	return out
}

func outcome(c equivalenceCell) string {
	if c.Allow {
		if c.ApprovalRequired {
			return "allow with approval"
		}
		return "allow"
	}
	return "deny (" + c.Why + ")"
}

const (
	// Accepted by the owner: the daemon gates the mode it selects.
	reasonDaemonRuntimesOnly = "ACCEPTED daemon: the entry lists runtimes; the daemon used to evaluate it with no runtime and deny, and now evaluates the mode it selects"
	// Follows from call and the MCP proxy naming the gateway runtime.
	reasonCallRuntimesOnly = "ACCEPTED call and MCP proxy: the entry lists runtimes; the request named no runtime and was denied, and it now names gateway"
	// A delivery-tier list became a runtime list.
	reasonNarrowTierList = "ACCEPTED tier list: the entry's list applied only to requests that named a delivery tier; as a runtime list it applies to every request that names a runtime, and this mode is not on it"
	reasonOther          = "a field other than the allow or deny answer differs"
)

// TestPolicyEquivalenceGolden compares the current answers with the recorded
// ones. Every cell that differs must appear in changed-decisions.golden.
func TestPolicyEquivalenceGolden(t *testing.T) {
	if _, err := connpolicy.ResolveExecutable("echo", "", sandboxPath); err != nil {
		t.Skip("echo is not available to resolve")
	}
	cells, cases := equivalenceCells(t)
	old := readLines(t, equivalenceGolden)
	if len(old) != len(cells) {
		t.Errorf("golden has %d cells, the grid has %d", len(old), len(cells))
	}

	keys := make([]string, 0, len(cells))
	for k := range cells {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var changed strings.Builder
	for _, k := range keys {
		w, ok := old[k]
		if !ok {
			t.Errorf("%s: missing from the golden", k)
			continue
		}
		var was equivalenceCell
		if err := json.Unmarshal([]byte(w), &was); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		got, _ := json.Marshal(cells[k])
		if w == string(got) {
			continue
		}
		now := cells[k]
		var reason string
		switch {
		case !was.Allow && now.Allow:
			if cases[k].hadRuntime {
				t.Errorf("%s: a request that named a runtime went from deny to allow; this widening has no explanation, stop and report it\n  was %s\n  now %s", k, w, got)
			}
			reason = reasonCallRuntimesOnly
			if strings.HasPrefix(cases[k].label, "daemon-") {
				reason = reasonDaemonRuntimesOnly
			}
		case was.Allow && !now.Allow:
			reason = reasonNarrowTierList
		default:
			reason = reasonOther
		}
		fmt.Fprintf(&changed, "%s => old: %s; new: %s; reason: %s\n", k, outcome(was), outcome(now), reason)
	}

	if *updateChangedDecisions {
		if err := os.WriteFile(changedGolden, []byte(changed.String()), 0o644); err != nil { //nolint:gosec // test data
			t.Fatal(err)
		}
		return
	}
	wantChanged, err := os.ReadFile(changedGolden)
	if err != nil {
		t.Fatal(err)
	}
	if string(wantChanged) != changed.String() {
		wantLines := strings.Split(string(wantChanged), "\n")
		gotLines := strings.Split(changed.String(), "\n")
		wantSet, gotSet := map[string]bool{}, map[string]bool{}
		for _, l := range wantLines {
			wantSet[l] = true
		}
		for _, l := range gotLines {
			gotSet[l] = true
		}
		n := 0
		for _, l := range gotLines {
			if !wantSet[l] && n < 10 {
				t.Errorf("changed decision not in %s:\n  %s", changedGolden, l)
				n++
			}
		}
		for _, l := range wantLines {
			if !gotSet[l] && n < 20 {
				t.Errorf("listed in %s but no longer changed:\n  %s", changedGolden, l)
				n++
			}
		}
		t.Fatalf("changed decisions differ from %s (rerun with -update-changed-decisions after reviewing them)", changedGolden)
	}
}
