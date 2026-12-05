package onboarding

import (
	"fmt"
	"strings"
)

// The markers around the generated part of docs/onboarding-spec.md.
const (
	DocsBegin = "{/* onboarding-copy:begin */}"
	DocsEnd   = "{/* onboarding-copy:end */}"
)

var stepHeadings = map[StepID]string{
	StepVault:   "Vault",
	StepConnect: "Connect a provider",
	StepBroker:  "Broker",
	StepAgents:  "Agents",
	StepCheck:   "Check",
	StepTry:     "Try it",
}

var pathHeadings = map[Path]string{PathCLI: "CLI", PathDocker: "Docker", PathDesktop: "Desktop app"}

// cell makes text safe inside a markdown table cell on a page that is read as MDX.
func cell(s string) string {
	r := strings.NewReplacer("|", `\|`, "<", "&lt;", ">", "&gt;", "{", "&#123;", "}", "&#125;", "\n", "<br />")
	return r.Replace(s)
}

func choicesText(cs []Choice) string {
	var parts []string
	for i, c := range cs {
		d := ""
		if c.Default {
			d = ", default"
		}
		line := fmt.Sprintf("%d. %s (%s%s)", i+1, c.Label, c.ID, d)
		if c.Hint != "" {
			line += ": " + c.Hint
		}
		parts = append(parts, line)
	}
	return strings.Join(parts, "\n")
}

// DocsMarkdown returns the generated part of docs/onboarding-spec.md: the copy
// of every step on every path, the errors, the release-dependent hints and the
// setup flags. It ends with a newline.
func DocsMarkdown() string {
	var b strings.Builder
	rows := []struct {
		name string
		get  func(StepCopy) string
	}{
		{"Title", func(c StepCopy) string { return c.Title }},
		{"Prompt", func(c StepCopy) string { return c.Prompt }},
		{"Choices", func(c StepCopy) string { return choicesText(c.Choices) }},
		{"Hint", func(c StepCopy) string { return c.Hint }},
		{"Command", func(c StepCopy) string { return c.Command }},
		{"Flag", func(c StepCopy) string { return c.Flag }},
		{"When done", func(c StepCopy) string { return c.Done }},
		{"When skipped", func(c StepCopy) string { return c.Skipped }},
		{"Not applicable", func(c StepCopy) string { return c.NotApplicable }},
	}
	for i, id := range Steps() {
		fmt.Fprintf(&b, "### %d. %s\n\n", i+1, stepHeadings[id])
		b.WriteString("| |")
		for _, p := range Paths() {
			b.WriteString(" " + pathHeadings[p] + " |")
		}
		b.WriteString("\n|---|" + strings.Repeat("---|", len(Paths())) + "\n")
		for _, r := range rows {
			vals := make([]string, 0, 3)
			any := false
			for _, p := range Paths() {
				v := r.get(Text(p, id))
				any = any || v != ""
				vals = append(vals, cell(v))
			}
			if !any {
				continue
			}
			fmt.Fprintf(&b, "| %s | %s |\n", r.name, strings.Join(vals, " | "))
		}
		b.WriteString("\n")
	}

	b.WriteString("### Errors\n\n| Code | Message | Next command |\n|---|---|---|\n")
	for _, e := range Catalogue() {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", e.Code, cell(e.Message), cell(e.Next))
	}

	b.WriteString("\n### Text that depends on the release\n\n| Where | Text |\n|---|---|\n")
	fmt.Fprintf(&b, "| Desktop app is published for this system | %s |\n", cell(hintTexts.DesktopApp))
	fmt.Fprintf(&b, "| macOS CLI is not signed | %s |\n", cell(hintTexts.Quarantine))
	fmt.Fprintf(&b, "| Windows CLI is not signed | %s |\n", cell(hintTexts.SmartScreen))
	fmt.Fprintf(&b, "| Linux without systemd, or WSL | %s |\n", cell(BrokerUnavailable+" The full explanation is printed by the broker platform check."))

	b.WriteString("\n### Items some machines show\n\n| Item | Path | System | Shown by default | Text |\n|---|---|---|---|---|\n")
	for _, x := range Extras() {
		fmt.Fprintf(&b, "| %s | %s | %s | %t | %s |\n", cell(x.Title), pathHeadings[x.Path], x.GOOS, x.VisibleByDefault, cell(x.Prompt+" "+x.Hint))
	}

	b.WriteString("\n### Flags of setup\n\n| Flag | Values |\n|---|---|\n")
	for _, f := range SetupFlags() {
		v := "a name"
		if len(f.Values) > 0 {
			v = strings.Join(f.Values, ", ")
		}
		if f.Flag == "--yes" {
			v = "no value"
		}
		fmt.Fprintf(&b, "| %s | %s |\n", f.Flag, v)
	}
	return b.String()
}

// ReplaceDocsSection returns doc with the part between the markers replaced by
// the generated markdown. It reports false when the markers are missing.
func ReplaceDocsSection(doc string) (string, bool) {
	begin := strings.Index(doc, DocsBegin)
	end := strings.Index(doc, DocsEnd)
	if begin < 0 || end < begin {
		return "", false
	}
	return doc[:begin+len(DocsBegin)] + "\n\n" + DocsMarkdown() + "\n" + doc[end:], true
}

// Paths of the generated files, relative to the repository root.
const (
	JSONPath = "web/src/lib/onboardingCopy.json"
	DocsPath = "docs/onboarding-spec.md"
)

// Regenerate is the command that rewrites both generated files.
const Regenerate = "go generate ./internal/onboarding"
