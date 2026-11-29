package configbackup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/keylatch/keylatch/internal/policy/connpolicy"
)

// configLocalKeys are config.json settings that belong to this machine and
// its key material, so a backup leaves them out and a restore keeps the
// value the machine already has:
//
//   - backends.<id>.credential_ref and the op and bw service_account_token_ref name a
//     vault access credential `keylatch backend login` stored here, wrapped
//     by this machine's key;
//   - allow_insecure_file_kek says how this machine keeps its vault key.
var configLocalKeys = [][]string{
	{"allow_insecure_file_kek"},
	{"op", "service_account_token_ref"},
	{"bw", "service_account_token_ref"},
	{"backends", "*", "credential_ref"},
}

func decodeObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("not a JSON object: %w", err)
	}
	if obj == nil {
		return nil, errors.New("not a JSON object")
	}
	return obj, nil
}

func encodeObject(obj map[string]any) ([]byte, error) {
	b, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// dropKey removes the value at keyPath ("*" matches every key of a map) and
// prunes maps it leaves empty below the top level.
func dropKey(obj map[string]any, keyPath []string) {
	if len(keyPath) == 1 {
		delete(obj, keyPath[0])
		return
	}
	visit := func(k string) {
		child, ok := obj[k].(map[string]any)
		if !ok {
			return
		}
		dropKey(child, keyPath[1:])
		if len(child) == 0 {
			delete(obj, k)
		}
	}
	if keyPath[0] == "*" {
		for k := range obj {
			visit(k)
		}
		return
	}
	visit(keyPath[0])
}

// copyKey sets keyPath in dst to its value in src, creating maps as needed.
func copyKey(dst, src map[string]any, keyPath []string) {
	if len(keyPath) == 1 {
		if v, ok := src[keyPath[0]]; ok {
			dst[keyPath[0]] = v
		}
		return
	}
	keys := []string{keyPath[0]}
	if keyPath[0] == "*" {
		keys = keys[:0]
		for k := range src {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		s, ok := src[k].(map[string]any)
		if !ok {
			continue
		}
		d, ok := dst[k].(map[string]any)
		if !ok {
			if _, exists := dst[k]; exists {
				continue
			}
			d = map[string]any{}
		}
		copyKey(d, s, keyPath[1:])
		if len(d) > 0 {
			dst[k] = d
		}
	}
}

// sanitizeConfig removes the machine-local keys from config.json.
func sanitizeConfig(data []byte) ([]byte, error) {
	obj, err := decodeObject(data)
	if err != nil {
		return nil, err
	}
	for _, k := range configLocalKeys {
		dropKey(obj, k)
	}
	return encodeObject(obj)
}

// mergeConfig is the config.json a restore writes: the backed-up settings,
// with this machine's own machine-local keys kept from current (nil when the
// machine has no config yet).
func mergeConfig(incoming, current []byte) ([]byte, error) {
	if current == nil {
		return incoming, nil
	}
	cur, err := decodeObject(current)
	if err != nil {
		// An unreadable current config has nothing worth keeping.
		return incoming, nil //nolint:nilerr // the current file is being replaced
	}
	in, err := decodeObject(incoming)
	if err != nil {
		return nil, err
	}
	kept := false
	for _, k := range configLocalKeys {
		if hasKey(cur, k) {
			copyKey(in, cur, k)
			kept = true
		}
	}
	if !kept {
		return incoming, nil
	}
	return encodeObject(in)
}

func hasKey(obj map[string]any, keyPath []string) bool {
	if len(keyPath) == 1 {
		_, ok := obj[keyPath[0]]
		return ok
	}
	for k, v := range obj {
		if keyPath[0] != "*" && k != keyPath[0] {
			continue
		}
		if child, ok := v.(map[string]any); ok && hasKey(child, keyPath[1:]) {
			return true
		}
	}
	return false
}

// sanitizeCustomSecrets drops custom secret entries an agent proposed that
// the owner never approved, and pending changes to approved ones. A pending
// proposal is a request, not configuration, and its value waits in the
// vault.
func sanitizeCustomSecrets(data []byte) ([]byte, error) {
	obj, err := decodeObject(data)
	if err != nil {
		return nil, err
	}
	list, _ := obj["secrets"].([]any)
	kept := make([]any, 0, len(list))
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("secrets: an entry is not an object")
		}
		if m["status"] == "pending" {
			continue
		}
		delete(m, "proposed")
		delete(m, "new_value")
		kept = append(kept, m)
	}
	obj["secrets"] = kept
	return encodeObject(obj)
}

func validateJSONObject(name string, data []byte) error {
	if _, err := decodeObject(data); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func validateJSONArrayOrObject(name string, data []byte) error {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return fmt.Errorf("%s: not valid JSON: %w", name, err)
	}
	switch v.(type) {
	case map[string]any, []any:
		return nil
	}
	return fmt.Errorf("%s: not a JSON object or array", name)
}

// validatePolicyDocument parses a policy document the way `policy import`
// does, so a restore never stores one the policy engine would refuse.
func validatePolicyDocument(name string, data []byte) error {
	d, err := connpolicy.Parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if want := SlotPolicyDir + "/" + connpolicy.FileName(d.Connection); want != name {
		return fmt.Errorf("%s: holds the policy of connection %q, which belongs in %s", name, d.Connection, want)
	}
	return nil
}
