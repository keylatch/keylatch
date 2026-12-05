// Command gencopy writes web/src/lib/onboardingCopy.json and the generated part
// of docs/onboarding-spec.md from internal/onboarding. Run it with
// `go generate ./internal/onboarding` after changing the copy.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/keylatch/keylatch/internal/onboarding"
)

func main() {
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	if err := run(*root); err != nil {
		fmt.Fprintln(os.Stderr, "gencopy:", err)
		os.Exit(1)
	}
}

func run(root string) error {
	data, err := onboarding.JSON()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, onboarding.JSONPath), data, 0o644); err != nil { //nolint:gosec // G306: a source file
		return err
	}
	docPath := filepath.Join(root, onboarding.DocsPath)
	doc, err := os.ReadFile(docPath) //nolint:gosec // G304: repository file
	if err != nil {
		return err
	}
	out, ok := onboarding.ReplaceDocsSection(string(doc))
	if !ok {
		return fmt.Errorf("%s needs %s and %s", onboarding.DocsPath, onboarding.DocsBegin, onboarding.DocsEnd)
	}
	return os.WriteFile(docPath, []byte(out), 0o644) //nolint:gosec // G306: a documentation file
}
