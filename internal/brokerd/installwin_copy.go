package brokerd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var windowsPrograms = []string{"keylatch.exe", "keylatchd.exe"}

func (in *WindowsInstaller) copier(ph ProgramHost) systemCopier {
	return systemCopier{ownFile: func(f *os.File, _ os.FileMode) error { return ph.SecureProgramFile(f) }, ownDir: ph.SecureProgramDir, write: in.copyWrite}
}

// installPrograms copies the running keylatch and the keylatchd beside it into
// the Program Files folder, where only the administrators can change them, unless
// the running keylatch already is the copy there and both programs pass the check
// the services make. It returns the keylatchd the services run. A user-owned
// package manager (Scoop) installs where any process of the user could replace
// the service's program, which runs as SYSTEM. Programs an administrator unpacked
// into that folder are owned by that administrator's own account, which a
// process of that account could change, so they are copied over themselves with
// the protected owner and DACL.
func (in *WindowsInstaller) installPrograms(ctx context.Context, daemon string) (string, error) {
	ph := in.Host
	self, err := ph.Executable()
	if err != nil {
		return "", fmt.Errorf("find the running keylatch: %w", err)
	}
	dir, err := ph.ProgramDir()
	if err != nil {
		return "", fmt.Errorf("find the Program Files folder: %w", err)
	}
	c := in.copier(ph)
	system := filepath.Join(dir, "keylatch.exe")
	resolved, rerr := filepath.EvalSymlinks(self)
	isCopy := strings.EqualFold(filepath.Clean(self), filepath.Clean(system)) || (rerr == nil && sameProgram(resolved, system))
	daemonCopy := filepath.Join(dir, "keylatchd.exe")
	if isCopy {
		// Already the system copy: its directory is set again all the same.
		if err := ph.SecureProgramDir(dir); err != nil {
			return "", fmt.Errorf("secure %s: %w", dir, err)
		}
		if ph.CheckTrusted(system) == nil && ph.CheckTrusted(daemonCopy) == nil {
			return daemon, nil
		}
	}
	keylatch, err := readProgram(self)
	if err != nil {
		return "", err
	}
	daemonImg, err := readProgram(daemon)
	if err != nil {
		return "", err
	}
	if err := c.ensureDir(dir, true); err != nil {
		return "", fmt.Errorf("make %s: %w", dir, err)
	}
	if err := c.writeCopyMarker(dir, windowsPrograms); err != nil {
		return "", err
	}
	if err := c.put(daemonCopy, daemonImg, 0o755); err != nil {
		return "", err
	}
	if err := checkProgramVersion(ctx, in.Run, daemonCopy); err != nil {
		_ = os.Remove(daemonCopy)
		return "", err
	}
	if err := c.put(filepath.Join(dir, "keylatch.exe"), keylatch, 0o755); err != nil {
		return "", err
	}
	fmt.Fprintf(in.outOrDiscard(), "copied keylatch.exe and keylatchd.exe into %s\n", dir)
	return daemonCopy, nil
}

// commandProgram is the program a service's command line starts: its first word,
// quoted or not.
func commandProgram(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if rest, ok := strings.CutPrefix(cmd, `"`); ok {
		if end := strings.Index(rest, `"`); end >= 0 {
			return rest[:end]
		}
	}
	if f := strings.Fields(cmd); len(f) > 0 {
		return f[0]
	}
	return ""
}

// pointService makes an existing service run exe, whether or not anything was
// copied: a service left on another program by an earlier install is pointed at
// it. The names of the services it changed are added to repointed.
func (in *WindowsInstaller) pointService(repointed *[]string, name, exe string, args []string) error {
	ph := in.Host
	image, err := ph.ServiceImage(name)
	if err != nil {
		return fmt.Errorf("read the image path of the %s service: %w", name, err)
	}
	if strings.EqualFold(filepath.Clean(commandProgram(image)), filepath.Clean(exe)) {
		return nil
	}
	if err := ph.SetServiceImage(name, exe, args); err != nil {
		return fmt.Errorf("point the %s service at %s: %w", name, exe, err)
	}
	*repointed = append(*repointed, name)
	return nil
}

// stopRepointed stops the services that were pointed at another program, which
// were running the old one.
func (in *WindowsInstaller) stopRepointed(names []string) error {
	ph := in.Host
	for _, n := range names {
		if err := ph.StopService(n); err != nil {
			return fmt.Errorf("stop the %s service so that it starts from the new program: %w", n, err)
		}
	}
	return nil
}

// programDir is the directory of the copies, or "" without a host that has one.
func (in *WindowsInstaller) programDir() string {
	dir, err := in.Host.ProgramDir()
	if err != nil {
		return ""
	}
	return dir
}

func (in *WindowsInstaller) programCopyLeftovers() []Leftover {
	if dir := in.programDir(); dir != "" {
		if _, marked := readCopyMarker(dir, windowsPrograms); marked {
			return []Leftover{{"program copy", dir}}
		}
	}
	return nil
}

// purgePrograms removes the programs setup copied, and only those.
func (in *WindowsInstaller) purgePrograms(p *purger) {
	dir := in.programDir()
	if dir == "" {
		return
	}
	if _, marked := readCopyMarker(dir, windowsPrograms); !marked {
		p.record("program copy", dir, PurgeMissing, "", nil)
		return
	}
	atRestart, err := removeCopies(dir, windowsPrograms)
	detail := ""
	if len(atRestart) > 0 {
		detail = "in use, so Windows deletes " + strings.Join(atRestart, ", ") + " and the folder at the next restart"
	}
	p.record("program copy", dir, PurgeRemoved, detail, err)
}
