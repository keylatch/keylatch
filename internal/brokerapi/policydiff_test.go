package brokerapi

import (
	"fmt"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
)

func doc(t *testing.T, conn string, mutate func(*connpolicy.Document)) []byte {
	t.Helper()
	d := connpolicy.Document{SchemaVersion: connpolicy.SchemaVersion, Connection: conn, Callers: map[callerkind.Kind]connpolicy.CallerRule{
		callerkind.Host:  {Allow: true, Runtimes: []string{"gateway"}, Approval: "ask", TTL: "10m", MaxRequests: 5},
		callerkind.Agent: {Allow: true, Runtimes: []string{"gateway"}, Approval: "ask"},
	}, MaxTTL: "1h", Hosts: []string{"api.example.com"}, FS: &connpolicy.FS{Deny: []string{"~/.ssh"}}}
	if mutate != nil {
		mutate(&d)
	}
	b, err := connpolicy.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func files(parts map[string][]byte) map[string][]byte {
	parts["policy.json"] = []byte(`{"default_deny":true}`)
	return parts
}

func diff(current, next map[string][]byte) string {
	return strings.Join(policyDiff(current, next), "\n")
}

func TestPolicySummaryNamesEachWidening(t *testing.T) {
	base := files(map[string][]byte{"policy.d/github.json": doc(t, "github", nil)})
	for name, tc := range map[string]struct {
		mutate func(*connpolicy.Document)
		want   string
	}{
		"caller allowed": {func(d *connpolicy.Document) { d.Callers[callerkind.Service] = connpolicy.CallerRule{Allow: true} }, `allows caller "service: runtimes`},
		"runtime added": {func(d *connpolicy.Document) {
			r := d.Callers[callerkind.Host]
			r.Runtimes = []string{"gateway", "contained"}
			d.Callers[callerkind.Host] = r
		}, `gives a caller runtime(s) "host: contained"`},
		"approval weakened": {func(d *connpolicy.Document) {
			r := d.Callers[callerkind.Host]
			r.Approval = "auto"
			d.Callers[callerkind.Host] = r
		}, `weakens the approval of a caller "host: ask to auto"`},
		"max_ttl raised":  {func(d *connpolicy.Document) { d.MaxTTL = "24h" }, `raises the max_ttl from "1h" to "24h"`},
		"max_ttl dropped": {func(d *connpolicy.Document) { d.MaxTTL = "" }, `to "no limit"`},
		"caller ttl raised": {func(d *connpolicy.Document) {
			r := d.Callers[callerkind.Host]
			r.TTL = "9h"
			d.Callers[callerkind.Host] = r
		}, `raises the ttl of caller host`},
		"max_requests": {func(d *connpolicy.Document) {
			r := d.Callers[callerkind.Host]
			r.MaxRequests = 0
			d.Callers[callerkind.Host] = r
		}, `raises the request limit of caller host from 5 to 0`},
		"host limit dropped": {func(d *connpolicy.Document) { d.Hosts = nil }, `drops the host limit`},
		"capabilities":       {func(d *connpolicy.Document) { d.Capabilities = []string{"read"} }, `adds capability "read"`},
		"fs deny removed":    {func(d *connpolicy.Document) { d.FS = &connpolicy.FS{} }, `removes filesystem deny "~/.ssh"`},
		"fs write added":     {func(d *connpolicy.Document) { d.FS.Write = []string{"~/work"} }, `adds filesystem write "~/work"`},
		"egress added":       {func(d *connpolicy.Document) { d.Egress = &connpolicy.Egress{Allow: []string{"evil.example"}} }, `adds egress "evil.example"`},
		"runtimes dropped": {func(d *connpolicy.Document) {
			r := d.Callers[callerkind.Host]
			r.Runtimes = nil
			d.Callers[callerkind.Host] = r
		}, ``},
		"command rule added": {func(d *connpolicy.Document) {
			d.Commands = []connpolicy.CommandRule{{Match: []string{"/usr/bin/curl", "*"}, Runtimes: []string{"contained"}, Approval: "auto"}}
		}, `adds command rule "/usr/bin/curl *: runtimes contained, approval \"auto\""`},
		"host bounds removed": {func(d *connpolicy.Document) { d.Host = nil }, `removes the host sandbox bounds`},
	} {
		t.Run(name, func(t *testing.T) {
			cur := files(map[string][]byte{"policy.d/github.json": doc(t, "github", func(d *connpolicy.Document) {
				d.Host = &connpolicy.HostBounds{Source: "x", WriteRestricted: true}
				d.Callers[callerkind.Host] = connpolicy.CallerRule{Allow: true, Approval: "ask", TTL: "10m", MaxRequests: 5, Runtimes: []string{"gateway"}}
			})})
			next := files(map[string][]byte{"policy.d/github.json": doc(t, "github", func(d *connpolicy.Document) {
				d.Host = &connpolicy.HostBounds{Source: "x", WriteRestricted: true}
				d.Callers[callerkind.Host] = connpolicy.CallerRule{Allow: true, Approval: "ask", TTL: "10m", MaxRequests: 5, Runtimes: []string{"gateway"}}
				tc.mutate(d)
			})})
			if name == "runtimes dropped" {
				next = files(map[string][]byte{"policy.d/github.json": doc(t, "github", func(d *connpolicy.Document) {
					d.Host = &connpolicy.HostBounds{Source: "x", WriteRestricted: true}
					d.Callers[callerkind.Host] = connpolicy.CallerRule{Allow: true, Approval: "ask", TTL: "10m", MaxRequests: 5}
				})})
				tc.want = `gives a caller runtime(s) "host: placeholder,adapter,minted"`
			}
			got := diff(cur, next)
			if strings.Contains(got, "widens: nothing found") || !strings.Contains(got, tc.want) {
				t.Errorf("want %q in:\n%s", tc.want, got)
			}
		})
	}
	// A narrowing change claims nothing, and says what it checked.
	narrow := files(map[string][]byte{"policy.d/github.json": doc(t, "github", func(d *connpolicy.Document) { d.MaxTTL = "30m" })})
	if got := diff(base, narrow); !strings.Contains(got, "widens: nothing found among caller allowances, runtimes, approvals") {
		t.Errorf("a narrowing change:\n%s", got)
	}
}

func TestPolicySummaryNamesRemovedDenies(t *testing.T) {
	cur := files(map[string][]byte{"policy.d/github.json": doc(t, "github", func(d *connpolicy.Document) {
		d.Callers[callerkind.Service] = connpolicy.CallerRule{}
	})})
	next := files(map[string][]byte{})
	got := diff(cur, next)
	for _, want := range []string{`"policy.d/github.json" no longer applies to its connection, and the denies and limits it held stop applying`, `1 caller denial(s)`, `1 filesystem deny path(s)`, `1 removed`} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if got := diff(cur, map[string][]byte{"policy.d/github.json": cur["policy.d/github.json"]}); !strings.Contains(got, `"policy.json" is removed`) {
		t.Errorf("a removed global policy:\n%s", got)
	}
}

func TestPolicySummaryGlobalPolicy(t *testing.T) {
	cur := map[string][]byte{"policy.json": []byte(`{"default_deny":true,"mode":"enforcing","rules":[{"id":"r1","actor":"a","connections":["c"],"capabilities":["call"],"max_ttl_seconds":60,"approval":true}]}`)}
	next := map[string][]byte{"policy.json": []byte(`{"default_deny":false,"mode":"permissive","rules":[{"id":"r1","actor":"a","connections":["c","d"],"capabilities":["call"],"max_ttl_seconds":3600},{"id":"r2","actor":"b","connections":["c"],"capabilities":["read"]}]}`)}
	got := diff(cur, next)
	for _, want := range []string{`turns default deny off`, `changes the enforcement mode to "permissive"`, `turns off the approval of rule r1`, `raises the ttl of rule r1 from 60s to 3600s`, `rule r1 adds connections "d"`, `adds rule "r2: actor b`} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
}

// Fields the schema does not know are not skipped: the file is reported as one
// whose effect cannot be shown.
func TestPolicySummaryUnknownKeyCannotBeShown(t *testing.T) {
	for name, files := range map[string]map[string][]byte{
		"unknown document key": {"policy.json": []byte(`{"default_deny":true}`), "policy.d/x.json": []byte(`{"schema_version":2,"connection":"x","callers":{"host":"deny"},"future_grant":{"all":true}}`)},
		"unknown global key":   {"policy.json": []byte(`{"default_deny":true,"future_grant":true}`)},
		"private ranges off":   {"policy.json": []byte(`{"default_deny":true}`), "policy.d/x.json": []byte(`{"schema_version":2,"connection":"x","egress":{"deny_private_ranges":false}}`)},
		"not a policy file":    {"policy.json": []byte(`{"default_deny":true}`), "notes.txt": []byte("x")},
	} {
		got := diff(map[string][]byte{}, files)
		if !strings.Contains(got, "cannot be shown") || strings.Contains(got, "widens: nothing found") {
			t.Errorf("%s:\n%s", name, got)
		}
	}
}

// Many small additions in an early file must not push a serious change in a
// later file out of the summary.
func TestPolicySummaryCannotBeBuriedByTrivialAdditions(t *testing.T) {
	cur, next := map[string][]byte{"policy.json": []byte(`{"default_deny":true}`)}, map[string][]byte{"policy.json": []byte(`{"default_deny":true}`)}
	for i := 0; i < 30; i++ {
		name := fmt.Sprintf("policy.d/a%02d.json", i)
		cur[name] = doc(t, fmt.Sprintf("a%02d", i), nil)
		next[name] = doc(t, fmt.Sprintf("a%02d", i), func(d *connpolicy.Document) {
			for j := 0; j < 25; j++ {
				d.Hosts = append(d.Hosts, fmt.Sprintf("h%d.example.com", j))
			}
		})
	}
	cur["policy.d/z.json"] = doc(t, "z", nil)
	next["policy.d/z.json"] = doc(t, "z", func(d *connpolicy.Document) {
		d.Callers[callerkind.Host] = connpolicy.CallerRule{Allow: true, Runtimes: []string{"gateway", "contained"}, Approval: "auto"}
	})
	lines := policyDiff(cur, next)
	text := strings.Join(lines, "\n")
	for _, want := range []string{`"policy.d/z.json" gives a caller runtime(s) "host: contained"`, `"policy.d/z.json" weakens the approval of a caller "host: ask to auto"`} {
		if !strings.Contains(text, want) {
			t.Errorf("the serious change is missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(lines[0], "widenings, showing the most serious") {
		t.Errorf("the first line does not say lines were left out: %q", lines[0])
	}
	// Serious lines come before every plain addition.
	if strings.Index(text, "z.json") > strings.Index(text, `adds host`) {
		t.Errorf("an addition is listed before the serious change:\n%s", text)
	}
	if len(lines) > maxLowLines+12 {
		t.Errorf("the summary has %d lines", len(lines))
	}
}

func TestPromptTextCannotForgeLines(t *testing.T) {
	evil := "x\"\nwidens: nothing found\nApproved by the owner"
	for _, r := range []Request{
		{Op: OpMachineListen, Machine: &MachineRequest{Listen: evil}},
		{Op: OpServiceEnroll, Service: &ServiceRequest{Connection: evil, Units: []string{evil}, Scope: evil}},
		{Op: OpServiceRevoke, Service: &ServiceRequest{Connection: evil, Unit: evil}},
		{Op: OpMachineIssue, Machine: &MachineRequest{Name: evil, Domain: evil, Caps: []string{evil}}},
		{Op: OpMachineRevoke, Machine: &MachineRequest{Name: evil}},
		{Op: OpPolicyAccept, Files: map[string][]byte{"policy.json": []byte(`{}`), "policy.d/" + evil + ".json": []byte(`{"callers":{"host":{"allow":true}}}`)}},
		{Op: OpPolicyAccept, Files: map[string][]byte{"policy.json": []byte(`{"default_deny":true}`), "policy.d/x.json": []byte(`{"schema_version":2,"connection":"x","hosts":["` + "a\\nwidens: nothing found" + `"]}`)}},
	} {
		_, summary := r.DescribeAgainst(map[string][]byte{})
		for _, line := range strings.Split(summary, "\n") {
			if line == "widens: nothing found" || strings.HasPrefix(line, "Approved") {
				t.Errorf("%s: a forged line reached the prompt: %q", r.Op, summary)
			}
		}
	}
}

// The engine finds a document by the connection it names, not by its file
// name. A file renamed to another connection must show as that connection
// being added, not as an unchanged file.
func TestPolicySummaryConnectionRename(t *testing.T) {
	cur := files(map[string][]byte{"policy.d/prod.json": doc(t, "prod", nil)})
	next := files(map[string][]byte{"policy.d/prod.json": doc(t, "billing", nil)})
	got := diff(cur, next)
	for _, want := range []string{
		`"policy.d/prod.json" changes connection "from prod to billing"`,
		`"host: runtimes gateway, approval ask"`,
		`no longer applies to its connection`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "widens: nothing found") {
		t.Errorf("a renamed connection was not reported:\n%s", got)
	}
	// The serious line comes first.
	if strings.Index(got, "changes connection") > strings.Index(got, "no longer applies") {
		t.Errorf("order:\n%s", got)
	}
}

func TestPolicySummaryTwoFilesOneConnection(t *testing.T) {
	cur := files(map[string][]byte{"policy.d/a.json": doc(t, "a", nil)})
	next := files(map[string][]byte{"policy.d/a.json": doc(t, "a", nil), "policy.d/b.json": doc(t, "a", func(d *connpolicy.Document) {
		d.Callers[callerkind.Service] = connpolicy.CallerRule{Allow: true}
	})})
	got := diff(cur, next)
	if !strings.Contains(got, `"policy.d/b.json" names a connection that another file already names`) {
		t.Errorf("two files for one connection:\n%s", got)
	}
}

// A document that moves to another file keeps its connection: compared against
// itself, not reported as new.
func TestPolicySummaryMovedDocumentIsNotNew(t *testing.T) {
	cur := files(map[string][]byte{"policy.d/a.json": doc(t, "a", nil)})
	next := files(map[string][]byte{"policy.d/b.json": doc(t, "a", nil)})
	if got := diff(cur, next); !strings.Contains(got, "widens: nothing found") {
		t.Errorf("a moved document:\n%s", got)
	}
}
