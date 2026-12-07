package configbackup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/keylatch/keylatch/internal/policy/connpolicy"
)

// Change kinds in a restore plan.
const (
	ChangeAdd    = "add"
	ChangeUpdate = "update"
	ChangeRemove = "remove"
	ChangeSame   = "unchanged"
)

// Change is what a restore does to one file.
type Change struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Diff is a line diff of the file (policy documents are described by
	// rule instead). It is empty for an unchanged file.
	Diff []string `json:"diff,omitempty"`
}

// Plan is a verified restore: every file has been checked and its target
// resolved, and nothing has been written yet.
type Plan struct {
	Changes []Change

	layout   Layout
	writes   map[string][]byte // disk path -> content, slot files and template files
	policy   map[string]connpolicy.Document
	policyIn bool
	dirs     map[string]map[string]bool // slot dir name -> base names the archive holds
}

// Pending reports whether the plan changes anything.
func (p *Plan) Pending() bool {
	for _, c := range p.Changes {
		if c.Kind != ChangeSame {
			return true
		}
	}
	return false
}

// Counts returns how many files each change kind touches.
func (p *Plan) Counts() map[string]int {
	out := map[string]int{}
	for _, c := range p.Changes {
		out[c.Kind]++
	}
	return out
}

// PolicyEntry reports whether an archive entry is policy: the rules file or a
// connection policy document. With the system broker installed the broker
// keeps these, so a restore sends them there instead of writing them.
func PolicyEntry(name string) bool {
	s, ok := slotFor(name)
	return ok && (s.Name == SlotRules || s.Name == SlotPolicyDir)
}

// CheckEntry runs on one entry the checks PlanRestore runs on every file of
// an archive, for entries a restore does not write to disk itself.
func CheckEntry(f File) error {
	s, ok := slotFor(f.Name)
	if !ok {
		return formatErr("entry %q is not a file a configuration backup may hold", f.Name)
	}
	if s.validate != nil {
		if err := s.validate(f.Name, f.Data); err != nil {
			return fmt.Errorf("%w: %v", ErrFormat, err)
		}
	}
	if s.Name == SlotPolicyDir {
		if _, err := connpolicy.Parse(f.Data); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrFormat, f.Name, err)
		}
	}
	return Scan([]File{f}, nil)
}

func readCurrent(p string) ([]byte, error) {
	b, err := os.ReadFile(p) //nolint:gosec // G304: p is an allowlisted keylatch config path
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// PlanRestore checks every file in a and works out what restoring it into l
// changes. It writes nothing. Directory slots (policy documents, provider
// templates) are replaced as a whole, the way `policy import` replaces the
// policy set; a single-file slot the archive does not hold is left as it is.
func PlanRestore(a *Archive, l Layout) (*Plan, error) {
	p := &Plan{
		layout: l,
		writes: map[string][]byte{},
		policy: map[string]connpolicy.Document{},
		dirs:   map[string]map[string]bool{},
	}
	for _, f := range a.Files {
		s, ok := slotFor(f.Name)
		if !ok {
			return nil, formatErr("entry %q is not a file a configuration backup may hold", f.Name)
		}
		if s.validate != nil {
			if err := s.validate(f.Name, f.Data); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrFormat, err)
			}
		}
		// The archive's content must hold no secret either: a file edited
		// after the backup was written is refused here.
		if err := Scan([]File{f}, nil); err != nil {
			return nil, err
		}
		target, err := l.diskPath(f.Name)
		if err != nil {
			return nil, err
		}
		current, err := readCurrent(target)
		if err != nil {
			return nil, fmt.Errorf("read current %s: %w", f.Name, err)
		}
		data := f.Data
		if f.Name == SlotConfig {
			if data, err = mergeConfig(f.Data, current); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrFormat, err)
			}
		}
		if s.Kind == slotDir {
			if p.dirs[s.Name] == nil {
				p.dirs[s.Name] = map[string]bool{}
			}
			p.dirs[s.Name][path.Base(f.Name)] = true
		}
		if s.Name == SlotPolicyDir {
			d, err := connpolicy.Parse(f.Data)
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %v", ErrFormat, f.Name, err)
			}
			p.policy[d.Connection] = d
			p.policyIn = true
			p.Changes = append(p.Changes, fileChange(f.Name, current, data))
			continue
		}
		c := fileChange(f.Name, current, data)
		if c.Kind != ChangeSame {
			p.writes[target] = data
		}
		p.Changes = append(p.Changes, c)
	}

	// Policy: one change per document, described by rule, against the stored set.
	if err := p.planPolicy(); err != nil {
		return nil, err
	}
	// Directory slots lose what the archive does not hold.
	for _, s := range slots {
		if s.Kind != slotDir {
			continue
		}
		root := l.Paths[s.Name]
		entries, err := os.ReadDir(root)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read current %s: %w", s.Name, err)
		}
		for _, e := range entries {
			if !e.Type().IsRegular() || !validDirEntry(e.Name(), s.Exts) || p.dirs[s.Name][e.Name()] {
				continue
			}
			if s.Name == SlotPolicyDir {
				continue // planPolicy lists removed documents
			}
			p.Changes = append(p.Changes, Change{Name: s.Name + "/" + e.Name(), Kind: ChangeRemove})
		}
	}
	sort.SliceStable(p.Changes, func(i, j int) bool { return p.Changes[i].Name < p.Changes[j].Name })
	return p, nil
}

// planPolicy replaces the per-file entries for policy documents with the
// policy engine's own description of each change. The policy store swaps the
// whole directory, so every file in it that the archive does not hold is
// listed as removed, readable or not.
func (p *Plan) planPolicy() error {
	dir := p.layout.Paths[SlotPolicyDir]
	current := map[string]connpolicy.Document{}
	var others []string // files in the directory that hold no readable document
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read current %s: %w", SlotPolicyDir, err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // G304: inside the policy directory
		d, perr := connpolicy.Parse(data)
		if rerr != nil || perr != nil || connpolicy.FileName(d.Connection) != e.Name() {
			others = append(others, e.Name())
			continue
		}
		current[d.Connection] = d
	}
	p.policyIn = p.policyIn || len(entries) > 0

	diff := connpolicy.Diff(current, p.policy)
	byConn := map[string]string{}
	for _, line := range diff {
		if len(line) > 2 {
			conn, _, _ := strings.Cut(line[2:], ":")
			byConn[conn] = line
		}
	}
	kept := p.Changes[:0]
	for _, c := range p.Changes {
		if !strings.HasPrefix(c.Name, SlotPolicyDir+"/") {
			kept = append(kept, c)
		}
	}
	p.Changes = kept
	seen := map[string]bool{}
	for _, conn := range append(connpolicy.Connections(p.policy), connpolicy.Connections(current)...) {
		if seen[conn] {
			continue
		}
		seen[conn] = true
		_, in := p.policy[conn]
		_, cur := current[conn]
		c := Change{Name: SlotPolicyDir + "/" + connpolicy.FileName(conn), Kind: ChangeSame}
		switch {
		case in && !cur:
			c.Kind = ChangeAdd
		case !in && cur:
			c.Kind = ChangeRemove
		case byConn[conn] != "":
			c.Kind = ChangeUpdate
		}
		if line := byConn[conn]; line != "" {
			c.Diff = []string{line}
		}
		p.Changes = append(p.Changes, c)
	}
	for _, name := range others {
		full := SlotPolicyDir + "/" + name
		if _, incoming := p.dirs[SlotPolicyDir][name]; incoming {
			// Replaced by a document of the archive; its old content was unreadable.
			for i := range p.Changes {
				if p.Changes[i].Name == full {
					p.Changes[i].Kind = ChangeUpdate
				}
			}
			continue
		}
		p.Changes = append(p.Changes, Change{Name: full, Kind: ChangeRemove, Diff: []string{"- not a readable policy document"}})
	}
	return nil
}

func fileChange(name string, current, incoming []byte) Change {
	switch {
	case current == nil:
		return Change{Name: name, Kind: ChangeAdd, Diff: lineDiff(nil, incoming)}
	case bytes.Equal(current, incoming), jsonEqual(current, incoming):
		return Change{Name: name, Kind: ChangeSame}
	default:
		return Change{Name: name, Kind: ChangeUpdate, Diff: lineDiff(current, incoming)}
	}
}

// jsonEqual reports whether a and b are the same JSON value. A backup stores
// sanitized files re-encoded, so key order and spacing may differ from the
// file on disk without any change in meaning.
func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// maxDiffLines bounds the LCS table; a larger file is reported as changed
// without a line diff.
const maxDiffLines = 2000

// lineDiff is a minimal line diff: "- " for a removed line, "+ " for an
// added one.
func lineDiff(before, after []byte) []string {
	a := splitLines(before)
	b := splitLines(after)
	if len(a) > maxDiffLines || len(b) > maxDiffLines {
		return []string{fmt.Sprintf("~ %d lines -> %d lines", len(a), len(b))}
	}
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, "- "+a[i])
			i++
		default:
			out = append(out, "+ "+b[j])
			j++
		}
	}
	for ; i < len(a); i++ {
		out = append(out, "- "+a[i])
	}
	for ; j < len(b); j++ {
		out = append(out, "+ "+b[j])
	}
	return out
}

func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// Apply writes the plan. Every file is first written to a temporary file
// beside its target; only when all of them are in place are they renamed
// over their targets, so a failure while staging leaves the configuration as
// it was. Policy documents go through connpolicy.Store.Replace, the path
// `policy import` uses.
func (p *Plan) Apply() error {
	staged := map[string]string{} // temp -> target
	cleanup := func() {
		for tmp := range staged {
			_ = os.Remove(tmp)
		}
	}
	targets := make([]string, 0, len(p.writes))
	for t := range p.writes {
		targets = append(targets, t)
	}
	sort.Strings(targets)
	for _, target := range targets {
		tmp, err := stage(target, p.writes[target])
		if err != nil {
			cleanup()
			return err
		}
		staged[tmp] = target
	}
	if p.policyIn {
		store := connpolicy.Store{Dir: p.layout.Paths[SlotPolicyDir]}
		if err := store.Replace(p.policy); err != nil {
			cleanup()
			return fmt.Errorf("restore policy: %w", err)
		}
	}
	var errs []error
	for tmp, target := range staged {
		if err := os.Rename(tmp, target); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", target, err))
			_ = os.Remove(tmp)
		}
	}
	for _, c := range p.Changes {
		if c.Kind != ChangeRemove || strings.HasPrefix(c.Name, SlotPolicyDir+"/") {
			continue
		}
		target, err := p.layout.diskPath(c.Name)
		if err == nil {
			err = os.Remove(target)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove %s: %w", c.Name, err))
		}
	}
	return errors.Join(errs...)
}

func stage(target string, data []byte) (string, error) {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("restore %s: %w", target, err)
	}
	f, err := os.CreateTemp(dir, ".restore-*")
	if err != nil {
		return "", fmt.Errorf("restore %s: %w", target, err)
	}
	fail := func(err error) (string, error) {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("restore %s: %w", target, err)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("restore %s: %w", target, err)
	}
	return f.Name(), nil
}
