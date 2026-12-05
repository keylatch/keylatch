package oskeystore_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Secrets reach the macOS keychain through the Security framework, never the security tool.
var securityToolMarkers = []string{"/usr/bin/security", "find-generic-password", "add-generic-password"}

// Each exemption must still contain a marker, so the list cannot go stale.
var securityToolExemptions = map[string]string{
	"internal/guard/hook/commands.go":           "deny rules that block agents from running the tool",
	"internal/doctor/checks_presence_right.go":  "`security authorizationdb read` reads the presence right, no secret values",
	"internal/brokerd/presence_authz_darwin.go": "`security authorizationdb read` reads the presence right, no secret values",
	"internal/brokerd/installmac.go":            "broker root in the System keychain, outside the user keychain store",
	"internal/brokerd/uninstallmac.go":          "uninstall --purge finds and deletes the broker's own root item in the System keychain; the value is never read (no -w or -g)",
	"tests/broker/brokertest/uninstall.go":      "the broker suite's teardown removes the presence right (`authorizationdb remove`) and the broker's own root item in the System keychain, on a host it installed the broker on; no user secret is read",
}

func TestNoSecurityToolOutsideExemptions(t *testing.T) {
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot determine test file path")
	}
	root := filepath.Join(filepath.Dir(self), "..", "..")

	hits := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		for _, m := range securityToolMarkers {
			if strings.Contains(string(content), m) {
				hits[rel] = true
				if _, exempt := securityToolExemptions[rel]; !exempt {
					t.Errorf("%s mentions %q; use internal/oskeystore instead", rel, m)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	for rel, why := range securityToolExemptions {
		if !hits[rel] {
			t.Errorf("exemption %s (%s) has no hit; remove it", rel, why)
		}
	}
}
