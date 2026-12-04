package brokerapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/policy"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
)

// maxLowLines bounds the lines for plain additions (hosts, egress, paths). Every
// other widening is always shown, so a pile of small additions cannot push a
// serious change out of view.
const maxLowLines = 12

// How serious a widening is, most serious first; also the order of the lines.
const (
	sevCaller   = iota // a caller kind newly allowed, or a file whose effect cannot be shown
	sevTier            // a runtime or a command rule added
	sevApproval        // an approval made weaker, a pin dropped
	sevDeny            // a deny removed, default deny or enforcement turned off
	sevLimit           // a limit raised or dropped
	sevAddition        // hosts, egress, paths, executables or units added
)

// DescribeAgainst is Describe for the request as it stands next to the policy
// now in force (relative file name to content). A policy change also says which
// files it adds, removes and changes, and lists what it widens, most serious
// first, one "widens:" line per file and kind of change. Texts from the files
// are quoted, so they cannot start a line of their own. A file that cannot be
// read with the real policy types is reported as one whose effect cannot be
// shown. Requests that do not change policy describe as Describe does.
func (r Request) DescribeAgainst(current map[string][]byte) (action, summary string) {
	action, summary = r.Describe()
	var next map[string][]byte
	switch r.Op {
	case OpPolicyAccept:
		next = r.Files
	case OpPolicyImport:
		if r.Bundle == nil {
			return action, summary
		}
		next = r.Bundle.Files
	default:
		return action, summary
	}
	return action, summary + "\n" + strings.Join(policyDiff(current, next), "\n")
}

type finding struct {
	sev        int
	file, verb string
	items      []string
}

type findings []finding

func (f *findings) add(sev int, file, verb string, items ...string) {
	for i := range *f {
		if g := &(*f)[i]; g.sev == sev && g.file == file && g.verb == verb {
			g.items = append(g.items, items...)
			return
		}
	}
	*f = append(*f, finding{sev, file, verb, items})
}

func (g finding) line() string {
	text := fmt.Sprintf("widens: %+q %s", g.file, g.verb)
	switch n := len(g.items); {
	case n == 0:
	case n <= 3:
		text += " " + quoteAll(g.items)
	default:
		text += fmt.Sprintf(" (%d): %s and %d more", n, quoteAll(g.items[:3]), n-3)
	}
	return text
}

func policyDiff(current, next map[string][]byte) []string {
	var f findings
	var addedFiles, changedFiles, removedFiles []string
	for _, n := range sortedNames(next) {
		old, had := current[n]
		switch {
		case !had:
			addedFiles = append(addedFiles, n)
		case !bytes.Equal(old, next[n]):
			changedFiles = append(changedFiles, n)
		}
		if !isDocument(n) {
			compareFile(&f, n, current[n], next[n])
		}
	}
	for _, n := range sortedNames(current) {
		if _, ok := next[n]; !ok {
			removedFiles = append(removedFiles, n)
			if !isDocument(n) {
				removedFile(&f, n, current[n])
			}
		}
	}
	compareDocuments(&f, current, next)
	files := fmt.Sprintf("files: %d added %s, %d changed %s, %d removed %s",
		len(addedFiles), nameList(addedFiles), len(changedFiles), nameList(changedFiles), len(removedFiles), nameList(removedFiles))

	slices.SortStableFunc(f, func(a, b finding) int {
		if a.sev != b.sev {
			return a.sev - b.sev
		}
		return strings.Compare(a.file+"\x00"+a.verb, b.file+"\x00"+b.verb)
	})
	var lines []string
	low := 0
	for _, g := range f {
		if g.sev == sevAddition {
			if low++; low > maxLowLines {
				continue
			}
		}
		lines = append(lines, g.line())
	}
	var out []string
	if low > maxLowLines {
		out = append(out, fmt.Sprintf("%d widenings, showing the most serious; %d plain addition line(s) are not shown", len(f), low-maxLowLines))
	}
	out = append(out, files)
	out = append(out, lines...)
	if len(f) == 0 {
		out = append(out, "widens: nothing found among caller allowances, runtimes, approvals, enforcement mode, default deny, denies, ttl and request limits, hosts, egress, filesystem paths, command rules and host bounds")
	}
	return out
}

func nameList(names []string) string {
	if len(names) > 5 {
		return quoteAll(names[:5]) + fmt.Sprintf(" and %d more", len(names)-5)
	}
	return quoteAll(names)
}

func sortedNames(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func strictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("trailing data")
	}
	return nil
}

func isDocument(name string) bool { return strings.HasPrefix(name, "policy.d/") }

type docFile struct {
	file string
	doc  connpolicy.Document
}

// compareDocuments pairs documents by the connection they name, which is how
// the engine finds them, and not by file name: a file renamed to another
// connection is one connection removed and one added, and the added one is
// compared against nothing. Two files naming one connection are flagged as well.
func compareDocuments(f *findings, current, next map[string][]byte) {
	old := map[string]docFile{}
	for _, n := range sortedNames(current) {
		if !isDocument(n) {
			continue
		}
		if d, err := parseDocument(current[n]); err == nil {
			if _, dup := old[d.Connection]; !dup {
				old[d.Connection] = docFile{n, d}
			}
		}
	}
	now := map[string]docFile{}
	for _, n := range sortedNames(next) {
		if !isDocument(n) {
			continue
		}
		d, err := parseDocument(next[n])
		if err != nil {
			f.add(sevCaller, n, "cannot be shown, its effect is not known:", err.Error())
			continue
		}
		if first, dup := now[d.Connection]; dup {
			f.add(sevCaller, n, "names a connection that another file already names:", fmt.Sprintf("%s (also %s)", d.Connection, first.file))
			continue
		}
		now[d.Connection] = docFile{n, d}
		if was, ok := current[n]; ok {
			if od, err := parseDocument(was); err == nil && od.Connection != d.Connection {
				f.add(sevCaller, n, "changes connection", fmt.Sprintf("from %s to %s", od.Connection, d.Connection))
			}
		}
		compareDocument(f, n, old[d.Connection].doc, d)
	}
	for _, conn := range slices.Sorted(mapKeysOf(old)) {
		if _, kept := now[conn]; !kept {
			removedDocument(f, old[conn].file, old[conn].doc)
		}
	}
}

func mapKeysOf[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func compareFile(f *findings, name string, old, next []byte) {
	cannot := func(err error) {
		f.add(sevCaller, name, "cannot be shown, its effect is not known:", err.Error())
	}
	if name == "policy.json" {
		var n, o policy.Policy
		if err := strictDecode(next, &n); err != nil {
			cannot(err)
			return
		}
		if old != nil {
			_ = strictDecode(old, &o)
		} else {
			o.DefaultDeny = true
			o.Mode = policy.ModeEnforcing
		}
		compareGlobal(f, name, o, n)
		return
	}
	cannot(fmt.Errorf("not a policy file"))
}

func parseDocument(b []byte) (connpolicy.Document, error) {
	if _, err := connpolicy.Parse(b); err != nil {
		return connpolicy.Document{}, err
	}
	var d connpolicy.Document
	if err := strictDecode(b, &d); err != nil {
		return connpolicy.Document{}, err
	}
	return d, nil
}

// removedFile reports what dropping a file takes away: a document's denies and
// limits stop applying, and the global policy's rules and default deny with it.
func removedFile(f *findings, name string, old []byte) {
	if name == "policy.json" {
		f.add(sevDeny, name, "is removed, with its default deny and enforcement mode")
		return
	}
	f.add(sevDeny, name, "is removed; what it held cannot be shown")
}

// removedDocument reports what dropping a connection's document takes away:
// its denies and limits stop applying.
func removedDocument(f *findings, name string, d connpolicy.Document) {
	var held []string
	denied := 0
	for _, r := range d.Callers {
		if !r.Allow {
			denied++
		}
	}
	if denied > 0 {
		held = append(held, fmt.Sprintf("%d caller denial(s)", denied))
	}
	if d.FS != nil && len(d.FS.Deny) > 0 {
		held = append(held, fmt.Sprintf("%d filesystem deny path(s)", len(d.FS.Deny)))
	}
	if d.Egress != nil && (d.Egress.DenyPrivateRanges == nil || *d.Egress.DenyPrivateRanges) {
		held = append(held, "the private-range egress deny")
	}
	if len(d.Hosts) > 0 {
		held = append(held, fmt.Sprintf("a limit of %d host(s)", len(d.Hosts)))
	}
	if d.MaxTTL != "" {
		held = append(held, "a ttl limit")
	}
	if d.Host != nil {
		held = append(held, "host sandbox bounds")
	}
	if len(held) > 0 {
		f.add(sevDeny, name, "no longer applies to its connection, and the denies and limits it held stop applying:", held...)
	}
}

var approvalStrength = map[string]int{"presence": 3, "ask": 2, "auto_if_contained": 1, "auto": 0}

func approvalOf(kind callerkind.Kind, r connpolicy.CallerRule) string {
	if r.Approval == "" {
		return connpolicy.DefaultApproval(kind)
	}
	return r.Approval
}

func runtimesOf(kind callerkind.Kind, r connpolicy.CallerRule) []string {
	if len(r.Runtimes) == 0 {
		return connpolicy.DefaultRuntimes(kind)
	}
	return r.Runtimes
}

func added(old, next []string) []string {
	var out []string
	for _, v := range next {
		if !slices.Contains(old, v) {
			out = append(out, v)
		}
	}
	return out
}

// restriction compares a list that limits something: an entry added widens
// it, and a list emptied removes the limit.
func restriction(f *findings, name, what string, old, next []string) {
	if len(old) > 0 && len(next) == 0 {
		f.add(sevLimit, name, "drops the "+what+" limit")
		return
	}
	if a := added(old, next); len(a) > 0 {
		f.add(sevAddition, name, "adds "+what, a...)
	}
}

func ttlText(f *findings, name, what, old, next string) {
	if old == next {
		return
	}
	o, oerr := time.ParseDuration(old)
	n, nerr := time.ParseDuration(next)
	if oerr != nil && old != "" || nerr != nil && next != "" {
		f.add(sevLimit, name, "changes the "+what+" in a form that cannot be compared:", next)
		return
	}
	if o > 0 && (n == 0 || n > o) {
		none := next
		if none == "" {
			none = "no limit"
		}
		f.add(sevLimit, name, fmt.Sprintf("raises the %s from %q to %q", what, old, none))
	}
}

func compareDocument(f *findings, name string, o, n connpolicy.Document) {
	restriction(f, name, "capability", o.Capabilities, n.Capabilities)
	restriction(f, name, "host", o.Hosts, n.Hosts)
	ttlText(f, name, "max_ttl", o.MaxTTL, n.MaxTTL)

	var oe, ne connpolicy.Egress
	if o.Egress != nil {
		oe = *o.Egress
	}
	if n.Egress != nil {
		ne = *n.Egress
	}
	if a := added(oe.Allow, ne.Allow); len(a) > 0 {
		f.add(sevAddition, name, "adds egress", a...)
	}
	deny := func(e connpolicy.Egress) bool { return e.DenyPrivateRanges == nil || *e.DenyPrivateRanges }
	if deny(oe) && !deny(ne) {
		f.add(sevDeny, name, "turns off the private-range egress deny")
	}

	var ofs, nfs connpolicy.FS
	if o.FS != nil {
		ofs = *o.FS
	}
	if n.FS != nil {
		nfs = *n.FS
	}
	if a := added(ofs.Read, nfs.Read); len(a) > 0 {
		f.add(sevAddition, name, "adds filesystem read", a...)
	}
	if a := added(ofs.Write, nfs.Write); len(a) > 0 {
		f.add(sevAddition, name, "adds filesystem write", a...)
	}
	if r := added(nfs.Deny, ofs.Deny); len(r) > 0 {
		f.add(sevDeny, name, "removes filesystem deny", r...)
	}

	compareHostBounds(f, name, o.Host, n.Host)
	compareCommands(f, name, o.Commands, n.Commands)

	kinds := slices.Clone(connpolicy.DocumentKinds)
	for k := range n.Callers {
		if !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	for _, k := range kinds {
		compareCaller(f, name, k, o.Callers[k], n.Callers[k])
	}
}

func compareHostBounds(f *findings, name string, o, n *connpolicy.HostBounds) {
	if o == nil {
		return
	}
	if n == nil {
		f.add(sevDeny, name, "removes the host sandbox bounds")
		return
	}
	if o.EgressRestricted && !n.EgressRestricted {
		f.add(sevDeny, name, "lifts the host egress restriction")
	}
	if o.WriteRestricted && !n.WriteRestricted {
		f.add(sevDeny, name, "lifts the host write restriction")
	}
	if a := added(o.EgressAllow, n.EgressAllow); len(a) > 0 {
		f.add(sevAddition, name, "adds host egress", a...)
	}
	if a := added(o.FSWrite, n.FSWrite); len(a) > 0 {
		f.add(sevAddition, name, "adds host filesystem write", a...)
	}
	if r := added(n.FSDeny, o.FSDeny); len(r) > 0 {
		f.add(sevDeny, name, "removes host filesystem deny", r...)
	}
}

func compareCommands(f *findings, name string, o, n []connpolicy.CommandRule) {
	key := func(c connpolicy.CommandRule) string { return strings.Join(c.Match, " ") }
	old := map[string]connpolicy.CommandRule{}
	for _, c := range o {
		old[key(c)] = c
	}
	seen := map[string]bool{}
	for _, c := range n {
		k := key(c)
		seen[k] = true
		oc, had := old[k]
		if !had {
			f.add(sevTier, name, "adds command rule", fmt.Sprintf("%s: runtimes %s, approval %q", k, strings.Join(c.Runtimes, ","), c.Approval))
			continue
		}
		if a := added(oc.Runtimes, c.Runtimes); len(a) > 0 {
			f.add(sevTier, name, "gives a command rule runtime(s)", fmt.Sprintf("%s: %s", k, strings.Join(a, ",")))
		}
		if approvalStrength[c.Approval] < approvalStrength[oc.Approval] {
			f.add(sevApproval, name, "weakens the approval of a command rule", fmt.Sprintf("%s: %q to %q", k, oc.Approval, c.Approval))
		}
		if oc.ExeSHA256 != "" && c.ExeSHA256 != oc.ExeSHA256 {
			f.add(sevApproval, name, "drops or changes the executable pin of a command rule", k)
		}
	}
	for k := range old {
		if !seen[k] {
			f.add(sevLimit, name, "removes a command rule, so the caller's own rule applies", k)
		}
	}
}

func compareCaller(f *findings, name string, kind callerkind.Kind, o, n connpolicy.CallerRule) {
	if !n.Allow {
		return
	}
	k := string(kind)
	if !o.Allow {
		f.add(sevCaller, name, "allows caller", fmt.Sprintf("%s: runtimes %s, approval %s", k, strings.Join(runtimesOf(kind, n), ","), approvalOf(kind, n)))
		return
	}
	if a := added(runtimesOf(kind, o), runtimesOf(kind, n)); len(a) > 0 {
		f.add(sevTier, name, "gives a caller runtime(s)", fmt.Sprintf("%s: %s", k, strings.Join(a, ",")))
	}
	if approvalStrength[approvalOf(kind, n)] < approvalStrength[approvalOf(kind, o)] {
		f.add(sevApproval, name, "weakens the approval of a caller", fmt.Sprintf("%s: %s to %s", k, approvalOf(kind, o), approvalOf(kind, n)))
	}
	restriction(f, name, "executable of caller "+k, o.Exe, n.Exe)
	restriction(f, name, "unit of caller "+k, o.Units, n.Units)
	ttlText(f, name, "ttl of caller "+k, o.TTL, n.TTL)
	if o.MaxRequests > 0 && (n.MaxRequests == 0 || n.MaxRequests > o.MaxRequests) {
		f.add(sevLimit, name, fmt.Sprintf("raises the request limit of caller %s from %d to %d (0 is none)", k, o.MaxRequests, n.MaxRequests))
	}
}

func compareGlobal(f *findings, name string, o, n policy.Policy) {
	if o.DefaultDeny && !n.DefaultDeny {
		f.add(sevDeny, name, "turns default deny off")
	}
	if o.Mode != n.Mode && n.Mode != policy.ModeEnforcing && n.Mode != "" {
		f.add(sevDeny, name, "changes the enforcement mode to", string(n.Mode))
	}
	old := map[string]policy.Rule{}
	for _, r := range o.Rules {
		old[r.ID] = r
	}
	for _, r := range n.Rules {
		oldRule, had := old[r.ID]
		if !had {
			f.add(sevCaller, name, "adds rule", fmt.Sprintf("%s: actor %s, connections %s, capabilities %s", r.ID, r.Actor, strings.Join(r.Connections, ","), strings.Join(r.Capabilities, ",")))
			continue
		}
		compareRule(f, name, oldRule, r)
	}
}

// compareRule reads a rule as generic JSON, so no field of it is skipped: a
// field that grants more is named, metadata is ignored, and any other change
// is reported as one whose effect cannot be shown.
func compareRule(f *findings, name string, o, n policy.Rule) {
	toMap := func(r policy.Rule) map[string]any {
		b, _ := json.Marshal(r)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}
	om, nm := toMap(o), toMap(n)
	keys := map[string]bool{}
	for k := range om {
		keys[k] = true
	}
	for k := range nm {
		keys[k] = true
	}
	list := func(v any) []string {
		var out []string
		if a, ok := v.([]any); ok {
			for _, e := range a {
				out = append(out, fmt.Sprint(e))
			}
		}
		return out
	}
	id := n.ID
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		ov, nv := om[k], nm[k]
		if fmt.Sprint(ov) == fmt.Sprint(nv) {
			continue
		}
		switch k {
		case "note", "created_at", "created_by":
		case "connections", "capabilities":
			if a := added(list(ov), list(nv)); len(a) > 0 {
				f.add(sevAddition, name, fmt.Sprintf("rule %s adds %s", id, k), a...)
			}
		case "commands", "cwds", "allowed_runtimes":
			restriction(f, name, fmt.Sprintf("%s of rule %s", k, id), list(ov), list(nv))
		case "max_ttl_seconds":
			if o.MaxTTLSeconds > 0 && (n.MaxTTLSeconds == 0 || n.MaxTTLSeconds > o.MaxTTLSeconds) {
				f.add(sevLimit, name, fmt.Sprintf("raises the ttl of rule %s from %ds to %ds (0 is none)", id, o.MaxTTLSeconds, n.MaxTTLSeconds))
			}
		case "approval":
			if o.Approval && !n.Approval {
				f.add(sevApproval, name, fmt.Sprintf("turns off the approval of rule %s", id))
			}
		case "budget":
			if o.Budget == nil && n.Budget != nil {
				f.add(sevLimit, name, fmt.Sprintf("rule %s now has its own request budget, which replaces the operator default budgets", id))
			} else if budgetLoosened(o.Budget, n.Budget) {
				f.add(sevLimit, name, fmt.Sprintf("removes or raises the request budget of rule %s", id))
			}
		case "approval_root_req", "approval_root":
			if nv == nil || ov != nil {
				f.add(sevApproval, name, fmt.Sprintf("weakens or changes %s of rule %s", k, id))
			}
		default:
			f.add(sevLimit, name, fmt.Sprintf("changes %s of rule %s; its effect cannot be shown", k, id))
		}
	}
}

// budgetLoosened is true when n lets more requests through than o: it removes
// the budget, raises the rate, or raises the requests allowed in one window (a
// longer window with a larger count has a lower rate but a bigger burst). A
// budget that cannot be read counts as loosened.
func budgetLoosened(o, n *policy.RequestBudget) bool {
	if o == nil {
		return false
	}
	if n == nil {
		return true
	}
	ow, oerr := o.WindowDuration()
	nw, nerr := n.WindowDuration()
	if oerr != nil || nerr != nil {
		return true
	}
	return n.MaxRequests > o.MaxRequests || float64(n.MaxRequests)/nw.Seconds() > float64(o.MaxRequests)/ow.Seconds()
}
