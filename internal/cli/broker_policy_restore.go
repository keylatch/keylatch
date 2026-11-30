package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/configbackup"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
)

// brokerPolicyPush is the policy a restore sends to the broker: the files the
// broker will hold afterwards, the policy they replace (base) and the changes
// the human approves.
type brokerPolicyPush struct {
	files   map[string][]byte
	base    string
	changes []configbackup.Change
}

func (p *brokerPolicyPush) pending() bool {
	for _, c := range p.changes {
		if c.Kind != configbackup.ChangeSame {
			return true
		}
	}
	return false
}

// brokerPolicyDocs parses the connection policy documents among the files.
func brokerPolicyDocs(files map[string][]byte) (map[string]connpolicy.Document, error) {
	docs := map[string]connpolicy.Document{}
	for name, body := range files {
		if !strings.HasPrefix(name, configbackup.SlotPolicyDir+"/") {
			continue
		}
		d, err := connpolicy.Parse(body)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		docs[d.Connection] = d
	}
	return docs, nil
}

// planBrokerPolicy works out what restoring the incoming policy files changes
// in the broker's policy. The documents replace the broker's as a set; the
// rules file is kept when the backup holds none.
func planBrokerPolicy(lookup llmcontext.Lookup, incoming map[string][]byte) (*brokerPolicyPush, error) {
	current, err := brokerPolicyBundle(lookup, "restore")
	if err != nil {
		return nil, err
	}
	// A stored document this version cannot read (one written with names an
	// older release used) must not block the restore that replaces it: the
	// broker already denies that connection, so it is reported as replaced.
	curDocs := map[string]connpolicy.Document{}
	unreadable := map[string]bool{}
	for name, body := range current {
		if !strings.HasPrefix(name, configbackup.SlotPolicyDir+"/") {
			continue
		}
		d, err := connpolicy.Parse(body)
		if err != nil {
			unreadable[name] = true
			continue
		}
		curDocs[d.Connection] = d
	}
	inDocs, err := brokerPolicyDocs(incoming)
	if err != nil {
		return nil, NewUsageError("restore: %v. Nothing was written.", err)
	}
	push := &brokerPolicyPush{files: map[string][]byte{}, base: brokerapi.PolicyBase(current)}
	for name, body := range current {
		if !configbackup.PolicyEntry(name) {
			push.files[name] = body
		}
	}
	if rules, ok := incoming[configbackup.SlotRules]; ok {
		push.files[configbackup.SlotRules] = rules
		kind := configbackup.ChangeSame
		switch cur, had := current[configbackup.SlotRules]; {
		case !had:
			kind = configbackup.ChangeAdd
		case !jsonSame(cur, rules):
			kind = configbackup.ChangeUpdate
		}
		push.changes = append(push.changes, configbackup.Change{Name: configbackup.SlotRules, Kind: kind})
	} else if cur, ok := current[configbackup.SlotRules]; ok {
		push.files[configbackup.SlotRules] = cur
	}
	for name, body := range incoming {
		if name != configbackup.SlotRules {
			push.files[name] = body
		}
	}

	byConn := map[string]string{}
	for _, line := range connpolicy.Diff(curDocs, inDocs) {
		if len(line) > 2 {
			conn, _, _ := strings.Cut(line[2:], ":")
			byConn[conn] = line
		}
	}
	for _, conn := range connpolicy.Connections(curDocs) {
		if _, kept := inDocs[conn]; !kept {
			ch := configbackup.Change{Name: configbackup.SlotPolicyDir + "/" + connpolicy.FileName(conn), Kind: configbackup.ChangeRemove}
			if line := byConn[conn]; line != "" {
				ch.Diff = []string{line}
			}
			push.changes = append(push.changes, ch)
		}
	}
	for name := range unreadable {
		if _, kept := incoming[name]; !kept {
			push.changes = append(push.changes, configbackup.Change{Name: name, Kind: configbackup.ChangeRemove,
				Diff: []string{"the stored document cannot be read by this version and is denied"}})
		}
	}
	for _, conn := range connpolicy.Connections(inDocs) {
		name := configbackup.SlotPolicyDir + "/" + connpolicy.FileName(conn)
		ch := configbackup.Change{Name: name, Kind: configbackup.ChangeSame}
		_, had := curDocs[conn]
		switch {
		case unreadable[name]:
			ch.Kind = configbackup.ChangeUpdate
			ch.Diff = []string{"the stored document cannot be read by this version and is denied"}
		case !had:
			ch.Kind = configbackup.ChangeAdd
		case byConn[conn] != "":
			ch.Kind = configbackup.ChangeUpdate
		}
		if line := byConn[conn]; line != "" && !unreadable[name] {
			ch.Diff = []string{line}
		}
		push.changes = append(push.changes, ch)
	}
	return push, nil
}

func jsonSame(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return bytes.Equal(a, b)
	}
	return reflect.DeepEqual(x, y)
}

// withBrokerPolicy replaces the policy among the files of a backup with the
// broker's, which is the policy in force when the broker is installed.
func withBrokerPolicy(lookup llmcontext.Lookup, files []configbackup.File) ([]configbackup.File, error) {
	policy, err := brokerPolicyBundle(lookup, "backup")
	if err != nil {
		return nil, err
	}
	out := make([]configbackup.File, 0, len(files)+len(policy))
	for _, f := range files {
		if !configbackup.PolicyEntry(f.Name) {
			out = append(out, f)
		}
	}
	names := make([]string, 0, len(policy))
	for name := range policy {
		if configbackup.PolicyEntry(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		out = append(out, configbackup.File{Name: name, Data: policy[name]})
	}
	return out, nil
}
