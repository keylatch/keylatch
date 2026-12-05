package brokerd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// installPrograms puts the running keylatch and the keylatchd beside it where the
// property lists name them, unless the running keylatch already is one of the
// system copies. A package manager that installs as the user (Homebrew) leaves
// them where other accounts can change them, and the broker runs as root.
func (in *MacInstaller) installPrograms() error {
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
	own := in.SystemOwn
	if own == nil {
		own = ownSystem
	}
	c := systemCopier{own: own, write: in.copyWrite}
	if err := c.ensureDir(libexec); err != nil {
		return fmt.Errorf("make /%s: %w", macLibexec, err)
	}
	if err := writeCopyMarker(libexec); err != nil {
		return err
	}
	for _, t := range []struct {
		name string
		img  programImage
	}{{"keylatchd", daemon}, {"keylatch", keylatch}} {
		if err := c.put(filepath.Join(libexec, t.name), t.img); err != nil {
			return err
		}
	}
	where := "/" + macLibexec
	// /usr/local/bin belongs to Homebrew on an Intel Mac, which is the user's: a
	// copy there would not be one only root can change.
	if in.binDirClosed(bin) {
		if err := c.put(filepath.Join(bin, "keylatch"), keylatch); err != nil {
			return err
		}
		where += " and /" + macBinDir
	}
	fmt.Fprintf(in.out(), "copied keylatch and keylatchd into %s\n", where)
	return nil
}

// binDirClosed reports that /usr/local/bin may hold a copy: it is missing, so the
// copy makes it, or it belongs to root and is closed to writers.
func (in *MacInstaller) binDirClosed(bin string) bool {
	if _, err := os.Stat(bin); err != nil {
		return true
	}
	if in.Root != "/" {
		return true
	}
	return verifyRootOwned(bin, in.Root, 0) == nil
}

func (in *MacInstaller) out() io.Writer {
	if in.Out == nil {
		return io.Discard
	}
	return in.Out
}

// removeProgramCopies removes the programs Install copied, and only those.
func (in *MacInstaller) removeProgramCopies() error {
	libexec := in.path(macLibexec)
	if !hasCopyMarker(libexec) {
		return nil
	}
	bin := filepath.Join(in.path(macBinDir), "keylatch")
	if info, err := os.Lstat(bin); err == nil && info.Mode().IsRegular() {
		if err := os.Remove(bin); err != nil {
			return err
		}
	}
	return removeCopies(libexec, "keylatchd", "keylatch")
}

// programCopyLeftovers lists the copies a purge removes.
func (in *MacInstaller) programCopyLeftovers() []Leftover {
	libexec := in.path(macLibexec)
	if !hasCopyMarker(libexec) {
		return nil
	}
	out := []Leftover{{"program copy", "/" + macLibexec}}
	if info, err := os.Lstat(filepath.Join(in.path(macBinDir), "keylatch")); err == nil && info.Mode().IsRegular() {
		out = append(out, Leftover{"program copy", "/" + macBinDir + "/keylatch"})
	}
	return out
}
