package cli

import (
	"errors"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// delegate runs the handler of another command on behalf of from. Flags that
// from shares with the target (see flagsFrom) already hold their values; flags
// both declare separately are copied when set on from. The target is never
// registered; it only supplies the handler.
func delegate(from, to *cobra.Command, args []string) error {
	if to.RunE == nil {
		return errors.New("internal: command has no handler")
	}
	to.SetContext(from.Context())
	to.SetIn(from.InOrStdin())
	to.SetOut(from.OutOrStdout())
	to.SetErr(from.ErrOrStderr())
	from.Root().PersistentFlags().VisitAll(func(f *pflag.Flag) {
		if to.Flags().Lookup(f.Name) == nil {
			shared(to.Flags(), f)
		}
	})
	var failed error
	from.Flags().VisitAll(func(f *pflag.Flag) {
		if !f.Changed || failed != nil {
			return
		}
		if tf := to.Flags().Lookup(f.Name); tf != nil && tf != f {
			failed = copyFlag(f, tf)
		}
	})
	if failed != nil {
		return failed
	}
	return to.RunE(to, args)
}

func copyFlag(from, to *pflag.Flag) error {
	if sv, ok := from.Value.(pflag.SliceValue); ok {
		if tv, ok := to.Value.(pflag.SliceValue); ok {
			if err := tv.Replace(sv.GetSlice()); err != nil {
				return err
			}
			to.Changed = true
			return nil
		}
	}
	if err := to.Value.Set(from.Value.String()); err != nil {
		return err
	}
	to.Changed = true
	return nil
}

// flagsFrom makes dst accept the named flags of src. The flags are shared, so
// a value parsed on dst is the value src's handler reads.
func flagsFrom(dst, src *cobra.Command, names ...string) {
	for _, n := range names {
		f := src.Flags().Lookup(n)
		if f == nil {
			panic("internal: no flag " + n + " on " + src.Name())
		}
		if dst.Flags().Lookup(n) == nil {
			shared(dst.Flags(), f)
		}
	}
}

// allFlagsFrom shares every flag src declares that dst does not already have.
func allFlagsFrom(dst, src *cobra.Command) {
	src.Flags().VisitAll(func(f *pflag.Flag) {
		if dst.Flags().Lookup(f.Name) == nil {
			shared(dst.Flags(), f)
		}
	})
}

// shared adds f to fs without the "required" mark of the command it came from:
// the command that owns the new flag decides what is required, and the shared
// handler is called directly, so cobra never enforces the old mark.
func shared(fs *pflag.FlagSet, f *pflag.Flag) {
	delete(f.Annotations, cobra.BashCompOneRequiredFlag)
	fs.AddFlag(f)
}
