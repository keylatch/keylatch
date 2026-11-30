package cli_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/testutil"
)

// exampleLines returns the invocations in a command's Example: the lines that
// carry the binary name, with a leading pipeline and a trailing comment removed.
func exampleLines(example string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(example, "\\\n", " "), "\n") {
		line = strings.TrimSpace(line)
		if i := strings.LastIndex(line, "| keylatch "); i >= 0 {
			line = line[i+2:]
		}
		if !strings.HasPrefix(line, "keylatch ") {
			continue
		}
		if i := strings.Index(line, " >"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		out = append(out, line)
	}
	return out
}

// shellWords splits an invocation into words, honouring single and double quotes.
func shellWords(s string) []string {
	var words []string
	var cur strings.Builder
	var quote rune
	started := false
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, started = r, true
		case r == ' ' || r == '\t':
			if started || cur.Len() > 0 {
				words = append(words, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteRune(r)
		}
	}
	if started || cur.Len() > 0 {
		words = append(words, cur.String())
	}
	return words
}

// runnableExamples are the examples that are safe to run against a hermetic
// configuration with no backend and no daemon. Every other example is parsed:
// it must name a command of the tree and use only flags that command declares.
var runnableExamples = map[string]bool{
	"help": true, "help run": true, "help policy allow": true, "help modes": true,
	"config get": true, "config get --json": true, "policy list": true, "connection list": true, "connection list --json": true,
}

func TestHelpExamplesAreRealInvocations(t *testing.T) {
	testutil.SetupHermeticConfig(t)
	root := cli.NewRootCommand()
	root.InitDefaultHelpCmd()

	var walk func(c *cobra.Command)
	n := 0
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			if sub.Hidden {
				continue
			}
			for _, line := range exampleLines(sub.Example) {
				n++
				args := shellWords(line)[1:]
				t.Run(line, func(t *testing.T) {
					tree := cli.NewRootCommand()
					tree.InitDefaultHelpCmd()
					found, rest, err := tree.Find(args)
					require.NoError(t, err, line)
					require.NotNil(t, found)
					assert.NotEqual(t, "keylatch", found.CommandPath(), "%q names no command", line)
					assert.False(t, found.Hidden, "%q is an example of %q but resolves to the hidden %q", line, sub.CommandPath(), found.CommandPath())
					require.NoError(t, found.ParseFlags(rest), line)
				})
				if runnableExamples[strings.TrimPrefix(line, "keylatch ")] {
					t.Run("run "+line, func(t *testing.T) {
						testutil.SetupHermeticConfig(t)
						r := cli.NewRootCommand()
						var out bytes.Buffer
						r.SetOut(&out)
						r.SetErr(&out)
						r.SetArgs(args)
						err := r.ExecuteContext(context.Background())
						if err != nil {
							for _, bad := range []string{"unknown command", "unknown flag", "unknown shorthand", "accepts ", "requires ", "invalid argument"} {
								assert.NotContains(t, err.Error(), bad, "the example %q is not a valid invocation", line)
							}
						}
					})
				}
			}
			walk(sub)
		}
	}
	walk(root)
	require.Greater(t, n, 50, "every visible command carries examples")
}
