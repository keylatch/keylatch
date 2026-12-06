package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/appcatalog"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

// catalogInapplicableFlags are the connect flags that describe a provider
// template's fields or a hand-written binding; a catalog app has neither.
var catalogInapplicableFlags = []string{
	"field", "stdin-field", "from-env", "local-only", "provider-ref",
	"host", "slot", "env", "placeholder-prefix", "placeholder-min-length", "test-url", "expect",
	"account", "class", "namespace", "mode", "json",
}

// connectCatalog stores a catalog app as a custom secret, exactly as
// `secret add` would with the entry's hosts and injection rule.
func connectCatalog(c *cobra.Command, e appcatalog.Entry) error {
	f := c.Flags()
	var misused []string
	for _, name := range catalogInapplicableFlags {
		if f.Changed(name) {
			misused = append(misused, "--"+name)
		}
	}
	if len(misused) > 0 {
		return NewUsageError("%s is a catalog app: %s do not apply to it (use --ref to take the key from an external store)", e.App, strings.Join(misused, ", "))
	}
	ref, _ := f.GetString("ref")
	accept, _ := f.GetBool("accept-unverified")

	secret, err := e.Secret(time.Now())
	if err != nil {
		return NewUsageError("catalog entry %s is invalid: %v", e.App, err)
	}
	errOut := c.ErrOrStderr()
	fmt.Fprintf(errOut, "Connecting %s (%s) as a custom secret\n", displaySafe(e.Name), displaySafe(e.App))
	fmt.Fprintf(errOut, "  hosts:      %s\n", displaySafe(strings.Join(secret.Hosts, ", ")))
	rule := secret.Kind()
	if secret.Injection.Format != "" {
		rule += " = " + secret.Injection.Format
	}
	fmt.Fprintf(errOut, "  injection:  %s\n", displaySafe(rule))

	if !e.Verified {
		if err := confirmUnverified(c, accept); err != nil {
			return err
		}
	}
	if interactiveStdin() {
		fmt.Fprintf(errOut, "  Create the key at: %s\n", displaySafe(e.KeyURL))
	}

	inj := e.Inject
	return runSecretAdd(c, secretAddInput{
		name: e.App, hosts: e.Hosts, baseURLEnv: e.BaseURLEnv, injection: &inj,
		ref: ref, valueStdin: ref == "",
	})
}

// confirmUnverified makes sure a person has seen the hosts and rule of an entry
// that was not checked against the vendor's documentation. It never replaces
// approval: an agent or piped connect stays pending whatever is answered here.
func confirmUnverified(c *cobra.Command, accepted bool) error {
	fmt.Fprintln(c.ErrOrStderr(), "  unverified: these hosts and this rule were not checked against the vendor's documentation; the key is sent to those hosts.")
	if accepted {
		return nil
	}
	if !interactiveStdin() || llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
		return NewUsageError("this catalog app is unverified: review the hosts and injection above and pass --accept-unverified to connect it without a terminal prompt")
	}
	if !confirmPrompt(c, "Connect anyway? [y/N]: ") {
		return withExitCode(exitcode.UserError, fmt.Errorf("[keylatch] aborted"))
	}
	return nil
}

// unknownProviderError names the closest providers and apps and points to search.
func unknownProviderError(id string) error {
	msg := fmt.Sprintf("%q is not a provider template or a catalog app.", displaySafe(id))
	if ix, err := catalogIndex(); err == nil {
		if hits, _ := ix.Search(appcatalog.Query{Text: id, Limit: 5}); len(hits) > 0 {
			msg += "\n\n  Closest matches:"
			for _, h := range hits {
				msg += fmt.Sprintf("\n    %-24s %s (%s)", displaySafe(h.ID), displaySafe(h.Name), kindLabel(h.Item))
			}
		}
	}
	msg += "\n\n  Search the catalog by running 'keylatch connection add' on a terminal and typing a query"
	return NewUsageError("%s", msg)
}

const pickerLimit = 10

var errPickCancelled = withExitCode(exitcode.UserError, fmt.Errorf("[keylatch] connect cancelled"))

// chooseProvider asks which provider or app to connect when no id was given.
// It needs a person at a terminal; scripts and agents are told to search.
func chooseProvider(c *cobra.Command) (string, error) {
	useJSON, _ := c.Flags().GetBool("json")
	if !interactiveStdin() || useJSON || llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
		return "", NewUsageError("connect needs a provider or app id when it cannot ask: run 'keylatch connection add' on a terminal and type a query to find one, then run 'keylatch connection add <id>'")
	}
	ix, err := catalogIndex()
	if err != nil {
		return "", err
	}
	return pickProvider(c, ix, readLine)
}

// pickProvider is a line-based search picker: type a query to list the best
// matches, type a number to choose one. A reference to an existing vault item
// is set as --ref.
func pickProvider(c *cobra.Command, ix *appcatalog.Index, line func() string) (string, error) {
	id, ref, err := pickProviderRef(c.ErrOrStderr(), ix, line)
	if err != nil {
		return "", err
	}
	if ref != "" {
		if err := c.Flags().Set("ref", ref); err != nil {
			return "", NewUsageError("%v", err)
		}
	}
	return id, nil
}

// pickProviderRef is the search picker: it returns the id chosen and, for a
// catalog app whose key already lives in a vault, the reference to it.
func pickProviderRef(out io.Writer, ix *appcatalog.Index, line func() string) (id, ref string, err error) {
	fmt.Fprintln(out, "Search providers and apps by name or id; category:<name> lists a category.")
	var hits []appcatalog.Hit
	for {
		fmt.Fprint(out, "Search, or a number to choose (empty to cancel): ")
		in := strings.TrimSpace(line())
		if in == "" {
			return "", "", errPickCancelled
		}
		if n, err := strconv.Atoi(in); err == nil {
			if n < 1 || n > len(hits) {
				fmt.Fprintf(out, "There is no result %d.\n", n)
				continue
			}
			return chooseHit(out, hits[n-1], line)
		}
		var total int
		hits, total = ix.Search(appcatalog.Query{Text: in, Limit: pickerLimit})
		printPicks(out, in, hits, total)
	}
}

func printPicks(out io.Writer, query string, hits []appcatalog.Hit, total int) {
	if len(hits) == 0 {
		fmt.Fprintf(out, "No matches for %q.\n", query)
		return
	}
	for i, h := range hits {
		mark := ""
		if h.Kind == appcatalog.KindCatalog && !h.Verified {
			mark = "  (unverified)"
		}
		fmt.Fprintf(out, "%3d) %-22s %s [%s]%s\n", i+1, displaySafe(h.ID), displaySafe(h.Name), displaySafe(h.Category), mark)
	}
	if more := total - len(hits); more > 0 {
		fmt.Fprintf(out, "     %d more, refine the search\n", more)
	}
}

// chooseHit finishes the pick. For a catalog app the key can come from an
// existing vault item: its reference is returned.
func chooseHit(out io.Writer, h appcatalog.Hit, line func() string) (id, ref string, err error) {
	if h.Kind != appcatalog.KindCatalog {
		return h.ID, "", nil
	}
	fmt.Fprint(out, "Use an existing vault item instead of typing the key? [y/N]: ")
	if answer := strings.ToLower(strings.TrimSpace(line())); answer != "y" && answer != "yes" {
		return h.ID, "", nil
	}
	fmt.Fprint(out, "Reference (op://, aws-sm:// or hashivault://): ")
	ref = strings.TrimSpace(line())
	if ref == "" {
		return "", "", errPickCancelled
	}
	return h.ID, ref, nil
}
