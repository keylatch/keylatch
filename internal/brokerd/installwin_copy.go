package brokerd

import (
	"fmt"
	"path/filepath"
)

var windowsPrograms = []string{"keylatch.exe", "keylatchd.exe"}

// installPrograms copies the running keylatch and the keylatchd beside it into
// the Program Files folder, where only the administrators can change them, unless
// the running keylatch already is the copy there. It returns the keylatchd the
// services run and whether the programs were copied. A user-owned package manager
// (Scoop) installs where any process of the user could replace the service's
// program, which runs as SYSTEM.
func (in *WindowsInstaller) installPrograms(daemon string) (string, bool, error) {
	ph, ok := in.Host.(ProgramHost)
	if !ok {
		return daemon, false, nil
	}
	self, err := ph.Executable()
	if err != nil {
		return "", false, fmt.Errorf("find the running keylatch: %w", err)
	}
	dir, err := ph.ProgramDir()
	if err != nil {
		return "", false, fmt.Errorf("find the Program Files folder: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil && sameProgram(resolved, filepath.Join(dir, "keylatch.exe")) {
		return daemon, false, nil
	}
	keylatch, err := readProgram(self)
	if err != nil {
		return "", false, err
	}
	daemonImg, err := readProgram(daemon)
	if err != nil {
		return "", false, err
	}
	c := systemCopier{own: ph.SecurePath, write: in.copyWrite}
	if err := c.ensureDir(dir); err != nil {
		return "", false, fmt.Errorf("make %s: %w", dir, err)
	}
	if err := writeCopyMarker(dir); err != nil {
		return "", false, err
	}
	for _, t := range []struct {
		name string
		img  programImage
	}{{"keylatchd.exe", daemonImg}, {"keylatch.exe", keylatch}} {
		if err := c.put(filepath.Join(dir, t.name), t.img); err != nil {
			return "", false, err
		}
	}
	fmt.Fprintf(in.outOrDiscard(), "copied keylatch.exe and keylatchd.exe into %s\n", dir)
	return filepath.Join(dir, "keylatchd.exe"), true, nil
}

// pointService moves an existing service to the copied program: it was made by an
// install that ran the programs where they were.
func (in *WindowsInstaller) pointService(copied bool, name, exe string, args []string) error {
	if !copied {
		return nil
	}
	if err := in.Host.(ProgramHost).SetServiceImage(name, exe, args); err != nil {
		return fmt.Errorf("point the %s service at %s: %w", name, exe, err)
	}
	return nil
}

// programDir is the directory of the copies, or "" without a host that has one.
func (in *WindowsInstaller) programDir() string {
	ph, ok := in.Host.(ProgramHost)
	if !ok {
		return ""
	}
	dir, err := ph.ProgramDir()
	if err != nil {
		return ""
	}
	return dir
}

func (in *WindowsInstaller) programCopyLeftovers() []Leftover {
	if dir := in.programDir(); dir != "" && hasCopyMarker(dir) {
		return []Leftover{{"program copy", dir}}
	}
	return nil
}

// purgePrograms removes the programs setup copied, and only those.
func (in *WindowsInstaller) purgePrograms(p *purger) {
	dir := in.programDir()
	if dir == "" {
		return
	}
	if !hasCopyMarker(dir) {
		p.record("program copy", dir, PurgeMissing, "", nil)
		return
	}
	p.record("program copy", dir, PurgeRemoved, "", removeCopies(dir, windowsPrograms...))
}
