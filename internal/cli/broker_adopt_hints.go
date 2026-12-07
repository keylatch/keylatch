package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/registry"
)

// adoptRecorder is the in-user source of `broker adopt` that remembers which
// secret paths, custom bindings and policy files it handed over, so the command
// can say which connections arrive without a rule for host callers.
type adoptRecorder struct {
	*userSource
	paths    []string
	bindings map[string][]byte
	policy   map[string][]byte
}

func (r *adoptRecorder) Secrets(ctx context.Context) ([]brokerapi.Item, error) {
	items, err := r.userSource.Secrets(ctx)
	for _, it := range items {
		r.paths = append(r.paths, it.Path)
		if parts := strings.Split(it.Path, "/"); len(parts) == 4 && parts[1] == registry.CustomCategory && parts[3] == "binding" {
			if r.bindings == nil {
				r.bindings = map[string][]byte{}
			}
			r.bindings[parts[2]] = bytes.Clone(it.Value)
		}
	}
	return items, err
}

func (r *adoptRecorder) PolicyFiles() (map[string][]byte, error) {
	files, err := r.userSource.PolicyFiles()
	r.policy = files
	return files, err
}

// hostAllowCommands lists, for every adopted connection that neither has a
// rule for host callers nor falls under a fallback document that allows them,
// the command that allows one. A connection that binds hosts is served at the
// placeholder runtime, any other at the gateway. The default policy
// denies a host caller, so without the rule such a connection answers a run
// with a refusal.
func (r *adoptRecorder) hostAllowCommands() []string {
	conns := map[string]string{}
	for _, p := range r.paths {
		parts := strings.Split(p, "/")
		if len(parts) < 4 {
			continue
		}
		category, name := parts[1], parts[2]
		if category == registry.CustomCategory {
			conns[name] = connpolicy.RuntimeGateway
			var b registry.CustomBinding
			if json.Unmarshal(r.bindings[name], &b) == nil && len(b.Slots) > 0 {
				conns[name] = connpolicy.RuntimePlaceholder
			}
			continue
		}
		tmpl, err := registry.Get(name)
		if err != nil {
			continue
		}
		conns[name] = connpolicy.RuntimeGateway
		if b, ok := tmpl.Binding(); ok && len(b.Slots) > 0 {
			conns[name] = connpolicy.RuntimePlaceholder
		}
	}
	fallbackAllows := false
	for file, body := range r.policy {
		if !strings.HasPrefix(file, "policy.d/") {
			continue
		}
		d, err := connpolicy.Parse(body)
		if err != nil {
			continue
		}
		if rule, ruled := d.Callers[callerkind.Host]; ruled {
			if d.Connection == connpolicy.Fallback {
				fallbackAllows = rule.Allow
			} else {
				delete(conns, d.Connection)
			}
		}
	}
	if fallbackAllows {
		return nil
	}
	var out []string
	for name, mode := range conns {
		out = append(out, "keylatch policy allow "+name+" --as host --runtime "+mode)
	}
	sort.Strings(out)
	return out
}
