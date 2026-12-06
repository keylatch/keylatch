package brokerd

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// macCopyNames are the names a copy marker may list: the programs in the libexec
// directory, and the keylatch in /usr/local/bin.
var macCopyNames = []string{"keylatchd", "keylatch", "bin/keylatch"}

// closed is the check that path and the directories above it are root's and closed
// to other writers.
func (in *MacInstaller) closed(path string) error {
	if in.Closed != nil {
		return in.Closed(path)
	}
	if in.Root != "/" {
		return nil
	}
	return verifyRootClosed(path, "/")
}

func (in *MacInstaller) copier() systemCopier {
	c := systemCopier{ownFile: in.SystemOwnFile, ownDir: in.SystemOwnDir, write: in.copyWrite}
	if c.ownFile == nil {
		c.ownFile = ownSystemFile
	}
	if c.ownDir == nil {
		c.ownDir = ownSystemDir
	}
	return c
}

// installPrograms puts the running keylatch and the keylatchd beside it where the
// property lists name them, unless the running keylatch already is one of the
// system copies. A package manager that installs as the user (Homebrew) leaves
// them where other accounts can change them, and the broker runs as root.
//
// Nothing is written before the directory the programs go into, and every
// directory above it, are known to be root's and closed to other writers; and a
// directory that already holds programs a package installed is not written to.
func (in *MacInstaller) installPrograms(ctx context.Context) error {
	if in.Self == nil {
		return nil
	}
	self, err := in.Self()
	if err != nil {
		return fmt.Errorf("find the running keylatch: %w", err)
	}
	libexec, bin := in.path(macLibexec), in.path(macBinDir)
	if resolved, err := filepath.EvalSymlinks(self); err == nil && (sameProgram(resolved, filepath.Join(libexec, "keylatch")) || sameProgram(resolved, filepath.Join(bin, "keylatch"))) {
		return nil
	}
	if err := in.closed(libexec); err != nil {
		return fmt.Errorf("the programs are not copied into /%s, because a user could change what is there: %w", macLibexec, err)
	}
	if _, marked := readCopyMarker(libexec, macCopyNames); !marked && (present(filepath.Join(libexec, "keylatchd")) || present(filepath.Join(libexec, "keylatch"))) {
		return fmt.Errorf("/%s already holds programs that a package installed, and they are not replaced from here: run that install's own keylatch instead, sudo /%s/keylatch setup broker", macLibexec, macBinDir)
	}
	keylatch, err := readProgram(self)
	if err != nil {
		return err
	}
	daemonPath, err := findBeside("keylatchd", self, keylatch.from)
	if err != nil {
		return err
	}
	daemon, err := readProgram(daemonPath)
	if err != nil {
		return err
	}
	c := in.copier()
	if err := c.ensureDir(libexec, true); err != nil {
		return fmt.Errorf("make /%s: %w", macLibexec, err)
	}
	names := []string{"keylatchd", "keylatch"}
	if err := c.writeCopyMarker(libexec, names); err != nil {
		return err
	}
	daemonCopy := filepath.Join(libexec, "keylatchd")
	if err := c.put(daemonCopy, daemon, 0o755); err != nil {
		return err
	}
	if err := in.verifyCopy(ctx, daemonCopy); err != nil {
		return err
	}
	if err := c.put(filepath.Join(libexec, "keylatch"), keylatch, 0o755); err != nil {
		return err
	}
	if err := in.closed(filepath.Join(libexec, "keylatch")); err != nil {
		return fmt.Errorf("the copy of keylatch is not closed to other accounts: %w", err)
	}
	where := "/" + macLibexec
	// /usr/local/bin belongs to Homebrew on an Intel Mac, which is the user's: a
	// copy there would not be one only root can change.
	if in.closed(bin) == nil {
		if err := c.ensureDir(bin, false); err != nil {
			return err
		}
		if err := c.writeCopyMarker(libexec, append(names, "bin/keylatch")); err != nil {
			return err
		}
		if err := c.put(filepath.Join(bin, "keylatch"), keylatch, 0o755); err != nil {
			return err
		}
		if err := in.closed(filepath.Join(bin, "keylatch")); err != nil {
			_ = os.Remove(filepath.Join(bin, "keylatch"))
			return fmt.Errorf("the copy of keylatch in /%s is not closed to other accounts: %w", macBinDir, err)
		}
		where += " and /" + macBinDir
	} else {
		where += " (not /" + macBinDir + ": another account can change that directory)"
	}
	fmt.Fprintf(in.out(), "copied keylatch and keylatchd into %s\n", where)
	return nil
}

// verifyCopy checks the copy of keylatchd is closed to other accounts and runs it,
// from the root-owned file just written, to see that it is this keylatch's version.
// A copy that fails is removed.
func (in *MacInstaller) verifyCopy(ctx context.Context, daemonCopy string) error {
	err := in.closed(daemonCopy)
	if err == nil {
		err = checkProgramVersion(ctx, in.Run, daemonCopy)
	}
	if err != nil {
		_ = os.Remove(daemonCopy)
		return err
	}
	return nil
}

func (in *MacInstaller) out() io.Writer {
	if in.Out == nil {
		return io.Discard
	}
	return in.Out
}

// removeProgramCopies removes the programs the marker lists, and only those.
func (in *MacInstaller) removeProgramCopies() error {
	libexec := in.path(macLibexec)
	names, marked := readCopyMarker(libexec, macCopyNames)
	if !marked {
		return nil
	}
	for _, n := range names {
		if n == "bin/keylatch" {
			bin := filepath.Join(in.path(macBinDir), "keylatch")
			if info, err := os.Lstat(bin); err == nil && info.Mode().IsRegular() {
				if err := os.Remove(bin); err != nil {
					return err
				}
			}
		}
	}
	_, err := removeCopies(libexec, macCopyNames)
	return err
}

// programCopyLeftovers lists the copies a purge removes.
func (in *MacInstaller) programCopyLeftovers() []Leftover {
	libexec := in.path(macLibexec)
	names, marked := readCopyMarker(libexec, macCopyNames)
	if !marked {
		return nil
	}
	out := []Leftover{{"program copy", "/" + macLibexec}}
	for _, n := range names {
		if n != "bin/keylatch" {
			continue
		}
		if info, err := os.Lstat(filepath.Join(in.path(macBinDir), "keylatch")); err == nil && info.Mode().IsRegular() {
			out = append(out, Leftover{"program copy", "/" + macBinDir + "/keylatch"})
		}
	}
	return out
}
