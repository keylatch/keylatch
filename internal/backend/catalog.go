package backend

import "sort"

// Canonical backend identifiers. Aliases are accepted at CLI/config boundaries
// for user ergonomics, but config.json should persist these canonical names.
var canonicalBackends = map[string]string{
	"file":        "file",
	"keychain":    "keychain",
	"op":          "op",
	"bw":          "bw",
	"sops":        "sops",
	"vault":       "vault",
	"hashivault":  "vault",
	"aws-sm":      "aws-sm",
	"awssm":       "aws-sm",
	"aws-secrets": "aws-sm",
}

// CanonicalName normalizes a backend name and reports whether it is known.
func CanonicalName(name string) (string, bool) {
	if canonical, ok := canonicalBackends[name]; ok {
		return canonical, true
	}
	if canonical, ok := removedBackends[name]; ok {
		return canonical, true
	}
	canonical, ok := notInRelease[name]
	return canonical, ok
}

// KnownCanonicalNames returns the stable, user-selectable backend names.
func KnownCanonicalNames() []string {
	seen := make(map[string]bool, len(canonicalBackends))
	for _, canonical := range canonicalBackends {
		seen[canonical] = true
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
