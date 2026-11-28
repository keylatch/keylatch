package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/keylatch/keylatch/internal/appcatalog"
	"github.com/spf13/cobra"
)

func newCatalogCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "catalog",
		Short: "Work with the app catalog",
		Long: `The app catalog lists apps that can be connected as custom secrets without
writing their hosts and injection rule by hand. Find one with 'keylatch search'.
See docs/custom-secrets.md.`,
	}
	cmd.AddCommand(newCatalogValidateCmd())
	return cmd
}

func newCatalogValidateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate [file-or-dir...]",
		Short: "Check catalog entry files",
		Long: `Check entry files: one JSON object per line in <category>.jsonl, where the
file name is the category. With no argument the entries built into this binary
are checked. Every problem is printed as file:line: message and any problem
makes the command fail. Ids must not be provider template ids, and ids and
aliases must be unique.`,
		Example: `  keylatch catalog validate
  keylatch catalog validate ./entries ./extra/ai.jsonl`,
		RunE: func(c *cobra.Command, args []string) error {
			var problems []error
			var count int
			if len(args) == 0 {
				entries, err := appcatalog.LoadEmbedded(isTemplateID)
				count, problems = len(entries), splitErrors(err)
			} else {
				files, errs := readCatalogFiles(args)
				entries, err := appcatalog.Load(files, isTemplateID)
				count, problems = len(entries), append(errs, splitErrors(err)...)
			}
			if len(problems) > 0 {
				for _, p := range problems {
					fmt.Fprintln(c.ErrOrStderr(), p)
				}
				return NewUsageError("catalog: %d problem(s) found", len(problems))
			}
			fmt.Fprintf(c.OutOrStdout(), "catalog: %d entries valid\n", count)
			return nil
		},
	}
}

// splitErrors returns the errors joined into err, one by one.
func splitErrors(err error) []error {
	if err == nil {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return joined.Unwrap()
	}
	return []error{err}
}

// readCatalogFiles reads the named files and the .jsonl files directly inside
// the named directories. A path that cannot be read is reported with the rest.
func readCatalogFiles(args []string) ([]appcatalog.File, []error) {
	var files []appcatalog.File
	var errs []error
	for _, arg := range args {
		names := []string{arg}
		if info, err := os.Stat(arg); err == nil && info.IsDir() {
			names = nil
			dirEntries, err := os.ReadDir(arg)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", arg, err))
				continue
			}
			for _, d := range dirEntries {
				if !d.IsDir() && strings.HasSuffix(d.Name(), appcatalog.FileExt) {
					names = append(names, filepath.Join(arg, d.Name()))
				}
			}
			sort.Strings(names)
			if len(names) == 0 {
				errs = append(errs, fmt.Errorf("%s: no %s files", arg, appcatalog.FileExt))
			}
		}
		for _, name := range names {
			data, err := os.ReadFile(name) //nolint:gosec // G304: the file the user named
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, errors.Unwrap(err)))
				continue
			}
			files = append(files, appcatalog.File{Name: name, Data: data})
		}
	}
	return files, errs
}
