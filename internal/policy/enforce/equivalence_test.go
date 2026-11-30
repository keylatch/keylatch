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

// The equivalence golden records what Decide answers for every policy fixture,
// caller kind, runtime, connection, command and unit. It was recorded from the
// engine that had separate runtime and delivery-tier lists, with the old names
// mapped to the five modes, and it must not change: renaming a mode or merging
// the tier list into the runtime list never turns an allow into a deny or the
// other way round. The fixtures are the migrated ones.

const equivalenceGolden = "testdata/equivalence.golden"

var updateEquivalenceGolden = flag.Bool("update-equivalence-golden", false, "rewrite the equivalence golden")

// equivalenceCase is one runtime the grid asks for. approval says whether the
// golden records the approval of the cell: a request that named a delivery tier
// had one resolved, a request that named none did not.
type equivalenceCase struct {
	label    string
	runtime  string
	approval bool
}

var equivalenceCases = []equivalenceCase{
	{"none", "", false},
	{"gateway", "gateway", true},
	{"gateway-untiered", "gateway", false},
	{"minted-untiered", "minted", false},
	{"placeholder", "placeholder", true},
	{"adapter", "adapter", true},
	{"contained", "contained", true},
	{"raw", "raw", true},
}

// untieredNotComparable lists the fixtures whose runtime lists came from tier
// lists. A tier list never applied to a request that named none (call, the
// in-process run, policy check), while the runtime list applies to every
// request that names a runtime, so those cells are not part of the golden.
var untieredNotComparable = map[string]bool{
	"equivalence/tiers-by-kind":      true,
	"equivalence/runtimes-and-tiers": true,
	"equivalence/commands":           true,
	"equivalence/fallback":           true,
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

func equivalenceCells(t *testing.T) map[string]equivalenceCell {
	t.Helper()
	docs := loadEquivalenceFixtures(t)
	cells := map[string]equivalenceCell{}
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
							if !c.approval && untieredNotComparable[name] {
								continue
							}
							d := e.Decide(context.Background(), Request{
								Connection: conn, Runtime: c.runtime, Caller: kind, Unit: unit, Command: argv,
							})
							key := strings.Join([]string{name, conn, string(kind), "unit=" + unit, cmdName, c.label}, " ")
							cells[key] = projectCell(d, c)
						}
					}
				}
			}
		}
	}
	return cells
}

func TestPolicyEquivalenceGolden(t *testing.T) {
	if _, err := connpolicy.ResolveExecutable("echo", "", sandboxPath); err != nil {
		t.Skip("echo is not available to resolve")
	}
	cells := equivalenceCells(t)
	keys := make([]string, 0, len(cells))
	for k := range cells {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	if *updateEquivalenceGolden {
		var b strings.Builder
		for _, k := range keys {
			v, _ := json.Marshal(cells[k])
			fmt.Fprintf(&b, "%s => %s\n", k, v)
		}
		if err := os.WriteFile(equivalenceGolden, []byte(b.String()), 0o644); err != nil { //nolint:gosec // test data
			t.Fatal(err)
		}
		return
	}

	f, err := os.Open(equivalenceGolden)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	want := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), " => ")
		if !ok {
			t.Fatalf("malformed golden line %q", sc.Text())
		}
		want[k] = v
	}
	if len(want) != len(cells) {
		t.Errorf("golden has %d cells, the grid has %d", len(want), len(cells))
	}
	for _, k := range keys {
		got, _ := json.Marshal(cells[k])
		if w, ok := want[k]; !ok {
			t.Errorf("%s: missing from the golden", k)
		} else if w != string(got) {
			t.Errorf("%s:\n  golden %s\n  got    %s", k, w, got)
		}
	}
}
