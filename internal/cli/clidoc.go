package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Markers delimit the part of docs/cli-reference.md that is generated from the
// command tree. A test keeps the file and the tree from drifting apart. The
// docs site reads the file as MDX, so the markers are MDX comments.
const (
	ReferenceBegin = "{/* cli-reference:begin */}"
	ReferenceEnd   = "{/* cli-reference:end */}"
)

// ReferenceMarkdown renders every visible command of the tree: its usage, its
// description, its flags and its examples, in the order of the help output.
func ReferenceMarkdown(root *cobra.Command) string {
	root.InitDefaultHelpCmd()
	var b strings.Builder
	var walk func(c *cobra.Command, depth int)
	walk = func(c *cobra.Command, depth int) {
		cmds := append([]*cobra.Command(nil), c.Commands()...)
		sort.SliceStable(cmds, func(i, j int) bool { return cmds[i].Name() < cmds[j].Name() })
		for _, sub := range cmds {
			if sub.Hidden {
				continue
			}
			writeCommand(&b, sub, depth)
			walk(sub, depth+1)
		}
	}
	walk(root, 0)
	return strings.TrimRight(b.String(), "\n") + "\n"
}

func writeCommand(b *strings.Builder, c *cobra.Command, depth int) {
	heading := strings.Repeat("#", min(3+depth, 6))
	fmt.Fprintf(b, "%s `%s`\n\n", heading, c.CommandPath())
	if c.Short != "" {
		fmt.Fprintf(b, "%s.\n\n", mdxText(strings.TrimSuffix(c.Short, ".")))
	}
	fmt.Fprintf(b, "```\n%s\n```\n\n", c.UseLine())
	if long := strings.TrimSpace(c.Long); long != "" && long != strings.TrimSpace(c.Short) {
		// The long description is help-output text laid out for a terminal
		// (aligned columns, <placeholders>), so it is shown as it prints.
		fmt.Fprintf(b, "```text\n%s\n```\n\n", strings.ReplaceAll(long, "```", "'''"))
	}
	var rows []string
	c.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		name := "`--" + f.Name + "`"
		if f.Shorthand != "" {
			name = "`-" + f.Shorthand + "`, " + name
		}
		def := ""
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" && f.DefValue != "[]" {
			def = "`" + f.DefValue + "`"
		}
		usage := mdxText(strings.ReplaceAll(strings.ReplaceAll(f.Usage, "\n", " "), "|", "\\|"))
		rows = append(rows, fmt.Sprintf("| %s | %s | %s |", name, def, usage))
	})
	if len(rows) > 0 {
		b.WriteString("| Flag | Default | Description |\n|------|---------|-------------|\n")
		b.WriteString(strings.Join(rows, "\n"))
		b.WriteString("\n\n")
	}
	if ex := strings.TrimSpace(c.Example); ex != "" {
		fmt.Fprintf(b, "Examples:\n\n```\n%s\n```\n\n", dedent(ex))
	}
}

// mdxText escapes the characters MDX reads as JSX or expressions in running
// text, outside inline code spans.
func mdxText(s string) string {
	parts := strings.Split(s, "`")
	for i := 0; i < len(parts); i += 2 {
		parts[i] = strings.NewReplacer("<", "&lt;", ">", "&gt;", "{", "&#123;", "}", "&#125;").Replace(parts[i])
	}
	return strings.Join(parts, "`")
}

func dedent(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimPrefix(l, "  ")
	}
	return strings.Join(lines, "\n")
}
