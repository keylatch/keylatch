package sandbox

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
)

// HardenClaudeSettings merges what Keylatch needs from Claude Code's sandbox
// into a settings document and reports whether it changed:
//
//   - every keylatch entry leaves sandbox.excludedCommands, because an excluded
//     `keylatch run` starts its child outside the sandbox;
//   - sandbox.allowUnsandboxedCommands is false, so a command the sandbox
//     refuses cannot be retried outside it;
//   - the daemon sockets join sandbox.network.allowUnixSockets and local
//     binding is allowed, which the in-sandbox forwarder to the daemon needs.
//
// Everything else in the document is left as the user wrote it.
func HardenClaudeSettings(settings map[string]any, sockets []string) (bool, error) {
	_, changed, err := HardenClaudeSettingsRecorded(settings, sockets, false)
	return changed, err
}

// HardenClaudeSettingsRecorded is HardenClaudeSettings that also reports what it
// added to the socket allowance: the sockets it put in allowUnixSockets and the
// two network switches it turned on, so that an uninstall can take out those and
// nothing the user set. With claim, sockets already allowed are reported as added
// too when the sandbox is on (an upgrade adopting what an older install wrote);
// the document is unchanged by them. A switch that was already on is never
// reported: it is the user's.
func HardenClaudeSettingsRecorded(settings map[string]any, sockets []string, claim bool) (added StateDenies, changed bool, err error) {
	box, err := object(settings, "sandbox")
	if err != nil {
		return added, false, err
	}
	changed, err = dropKeylatchExclusions(box)
	if err != nil {
		return added, false, err
	}
	if v, ok := box["allowUnsandboxedCommands"]; !ok || v != false {
		box["allowUnsandboxedCommands"], changed = false, true
	}
	wasEnabled := box["enabled"] == true
	if !wasEnabled {
		box["enabled"], changed = true, true
	}
	if len(sockets) == 0 {
		return added, changed, nil
	}
	network, err := object(box, "network")
	if err != nil {
		return added, false, err
	}
	if v, ok := network["allowLocalBinding"]; !ok || v != true {
		network["allowLocalBinding"], changed, added.LocalBinding = true, true, true
	}
	// Linux seccomp cannot allow individual Unix socket paths.
	if runtime.GOOS == "linux" && network["allowAllUnixSockets"] != true {
		network["allowAllUnixSockets"], changed, added.AllUnixSockets = true, true, true
	}
	allowed, err := stringList(network, "allowUnixSockets")
	if err != nil {
		return added, false, err
	}
	for _, s := range sockets {
		switch {
		case !slices.Contains(allowed, s):
			allowed, changed, added.Sockets = append(allowed, s), true, append(added.Sockets, s)
		case claim && wasEnabled:
			added.Sockets = append(added.Sockets, s)
		}
	}
	network["allowUnixSockets"] = toAny(allowed)
	return added, changed, nil
}

func dropKeylatchExclusions(box map[string]any) (bool, error) {
	excluded, err := stringList(box, "excludedCommands")
	if err != nil {
		return false, err
	}
	kept := slices.DeleteFunc(slices.Clone(excluded), func(pattern string) bool {
		matches, _ := MatchKeylatch(pattern)
		return matches
	})
	if len(kept) == len(excluded) {
		return false, nil
	}
	if len(kept) == 0 {
		delete(box, "excludedCommands")
	} else {
		box["excludedCommands"] = toAny(kept)
	}
	return true, nil
}

// object returns the object under key, creating it when missing.
func object(parent map[string]any, key string) (map[string]any, error) {
	v, ok := parent[key]
	if !ok {
		child := map[string]any{}
		parent[key] = child
		return child, nil
	}
	child, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("existing %q value is not an object", key)
	}
	return child, nil
}

// stringList reads an array of strings; a missing key is an empty list.
func stringList(parent map[string]any, key string) ([]string, error) {
	v, ok := parent[key]
	if !ok {
		return nil, nil
	}
	items, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("existing %q value is not an array", key)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("existing %q array holds a value that is not a string", key)
		}
		out = append(out, s)
	}
	return out, nil
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// StateDenies is what DenyStateRead added to a settings document.
type StateDenies struct {
	DenyRead []string `json:"denyRead,omitempty"`
	Deny     []string `json:"deny,omitempty"`
	// Sockets are the entries an install added to sandbox.network.allowUnixSockets,
	// and AllUnixSockets and LocalBinding the switches of sandbox.network it turned
	// on. Only what is recorded is taken out again.
	Sockets        []string `json:"allowUnixSockets,omitempty"`
	AllUnixSockets bool     `json:"allowAllUnixSockets,omitempty"`
	LocalBinding   bool     `json:"allowLocalBinding,omitempty"`
	// Adopted counts the denyRead entries in DenyRead that were already present
	// and claimed; it is not recorded.
	Adopted int `json:"-"`
}

// Empty reports whether nothing was added.
func (d StateDenies) Empty() bool {
	return len(d.DenyRead) == 0 && len(d.Deny) == 0 && len(d.Sockets) == 0 && !d.AllUnixSockets && !d.LocalBinding
}

// With is d together with o.
func (d StateDenies) With(o StateDenies) StateDenies {
	for _, p := range o.DenyRead {
		if !slices.Contains(d.DenyRead, p) {
			d.DenyRead = append(d.DenyRead, p)
		}
	}
	for _, r := range o.Deny {
		if !slices.Contains(d.Deny, r) {
			d.Deny = append(d.Deny, r)
		}
	}
	for _, sock := range o.Sockets {
		if !slices.Contains(d.Sockets, sock) {
			d.Sockets = append(d.Sockets, sock)
		}
	}
	d.AllUnixSockets = d.AllUnixSockets || o.AllUnixSockets
	d.LocalBinding = d.LocalBinding || o.LocalBinding
	d.Adopted += o.Adopted
	return d
}

// ReadDenyRules turns state paths into Claude Code permission rules, a file rule
// and a directory rule for each. "~/x" stays home-relative, an absolute POSIX
// path gets the "//" prefix, and on Windows "C:\a\b" becomes "//c/a/b".
func ReadDenyRules(denyRead []string, goos string) []string {
	var out []string
	for _, p := range denyRead {
		base := strings.TrimRight(claudePath(p, goos), "/")
		if base == "" {
			continue
		}
		for _, rule := range []string{"Read(" + base + ")", "Read(" + base + "/**)"} {
			if !slices.Contains(out, rule) {
				out = append(out, rule)
			}
		}
	}
	return out
}

func claudePath(p, goos string) string {
	if goos == "windows" {
		p = strings.ReplaceAll(p, "\\", "/")
		if len(p) >= 2 && p[1] == ':' {
			return "//" + strings.ToLower(p[:1]) + p[2:]
		}
	}
	if strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

// DenyStateRead merges Keylatch's state paths into sandbox.filesystem.denyRead
// and the matching Read rules into permissions.deny, without turning the
// sandbox on. It reports only the entries it added, so they can be removed
// again without touching entries the user wrote. With claim, denyRead entries
// that are already present are reported as added too when the sandbox is on (an
// upgrade adopting what an older --sandbox install wrote); the document is
// unchanged by them. Permission rules are never claimed. changed is true when
// the document was modified.
func DenyStateRead(settings map[string]any, denyRead []string, goos string, claim bool) (added StateDenies, changed bool, err error) {
	box, err := object(settings, "sandbox")
	if err != nil {
		return added, false, err
	}
	filesystem, err := object(box, "filesystem")
	if err != nil {
		return added, false, err
	}
	denied, err := stringList(filesystem, "denyRead")
	if err != nil {
		return added, false, err
	}
	perms, err := object(settings, "permissions")
	if err != nil {
		return added, false, err
	}
	rules, err := stringList(perms, "deny")
	if err != nil {
		return added, false, err
	}
	for _, p := range denyRead {
		switch {
		case !slices.Contains(denied, p):
			denied, added.DenyRead, changed = append(denied, p), append(added.DenyRead, p), true
		case claim && box["enabled"] == true && !slices.Contains(added.DenyRead, p):
			added.DenyRead, added.Adopted = append(added.DenyRead, p), added.Adopted+1
		}
	}
	for _, r := range ReadDenyRules(denyRead, goos) {
		switch {
		case !slices.Contains(rules, r):
			rules, added.Deny, changed = append(rules, r), append(added.Deny, r), true
		}
	}
	if !changed {
		return added, false, nil
	}
	// filesystem.disabled is pre-existing behaviour of --sandbox; its presence in
	// Claude Code's schema is not confirmed here.
	if box["enabled"] == true && filesystem["disabled"] != false {
		filesystem["disabled"] = false
	}
	filesystem["denyRead"] = toAny(denied)
	perms["deny"] = toAny(rules)
	return added, true, nil
}

// RemoveStateDenies takes exactly the entries in d out of a settings document
// and reports whether it changed. Objects left empty by the removal are dropped.
func RemoveStateDenies(settings map[string]any, d StateDenies) (bool, error) {
	changed, err := removeRecordedSockets(settings, d)
	if err != nil {
		return false, err
	}
	for _, t := range []struct {
		parent []string
		key    string
		drop   []string
	}{{[]string{"sandbox", "filesystem"}, "denyRead", d.DenyRead}, {[]string{"permissions"}, "deny", d.Deny}} {
		chain := []map[string]any{settings}
		for _, k := range t.parent {
			next, ok := chain[len(chain)-1][k].(map[string]any)
			if !ok {
				chain = nil
				break
			}
			chain = append(chain, next)
		}
		if chain == nil || len(t.drop) == 0 {
			continue
		}
		node := chain[len(chain)-1]
		list, err := stringList(node, t.key)
		if err != nil {
			return false, err
		}
		kept := slices.DeleteFunc(slices.Clone(list), func(s string) bool { return slices.Contains(t.drop, s) })
		if len(kept) == len(list) {
			continue
		}
		changed = true
		if len(kept) > 0 {
			node[t.key] = toAny(kept)
			continue
		}
		delete(node, t.key)
		for i := len(chain) - 1; i > 0 && len(chain[i]) == 0; i-- {
			delete(chain[i-1], t.parent[i-1])
		}
	}
	return changed, nil
}

// removeRecordedSockets takes out of sandbox.network the entries and switches the
// install recorded, and nothing else: a socket the user allowed by hand, or a
// switch that was on before the install, stays.
func removeRecordedSockets(settings map[string]any, d StateDenies) (bool, error) {
	box, ok := settings["sandbox"].(map[string]any)
	if !ok {
		return false, nil
	}
	network, ok := box["network"].(map[string]any)
	if !ok {
		return false, nil
	}
	changed := false
	if len(d.Sockets) > 0 {
		allowed, err := stringList(network, "allowUnixSockets")
		if err != nil {
			return false, err
		}
		kept := slices.DeleteFunc(slices.Clone(allowed), func(s string) bool { return slices.Contains(d.Sockets, s) })
		if len(kept) != len(allowed) {
			changed = true
			if len(kept) == 0 {
				delete(network, "allowUnixSockets")
			} else {
				network["allowUnixSockets"] = toAny(kept)
			}
		}
	}
	for _, sw := range []struct {
		key      string
		recorded bool
	}{{"allowAllUnixSockets", d.AllUnixSockets}, {"allowLocalBinding", d.LocalBinding}} {
		if _, set := network[sw.key]; set && sw.recorded {
			delete(network, sw.key)
			changed = true
		}
	}
	if len(network) == 0 {
		delete(box, "network")
	}
	return changed, nil
}
