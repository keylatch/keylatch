package brokerd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// PlatformError says the system broker cannot run on this machine, and its
// text explains what keylatch does instead. Setup prints it and continues in
// in-user mode; 'keylatch setup broker' refuses with it.
type PlatformError struct {
	// Reason is what is missing, in a few words.
	Reason string
	// WSL says the machine is WSL, where systemd is one setting away.
	WSL bool
}

// ErrNoSystemd matches every PlatformError with errors.Is.
var ErrNoSystemd = errors.New("the system broker needs systemd")

// Is reports target as ErrNoSystemd.
func (e *PlatformError) Is(target error) bool { return target == ErrNoSystemd }

func (e *PlatformError) Error() string {
	if e.WSL {
		return `The system broker needs systemd, which is off in this WSL distribution.
To turn it on, add these lines to /etc/wsl.conf, run 'wsl --shutdown' from Windows,
open WSL again and run 'sudo keylatch setup broker':
  [boot]
  systemd=true
Until then keylatch runs in in-user mode.
`
	}
	return "the system broker needs systemd, and " + e.Reason + ".\n" + InUserModeExplanation
}

// InUserModeExplanation is what keylatch does on a machine without the broker:
// what in-user mode protects and what it does not (docs/security/threat-model.md,
// "What in-user mode does stop" and "Without the broker").
const InUserModeExplanation = `Keylatch runs here in in-user mode, the supported setup without systemd.
In-user mode protects against easy mistakes:
  - no plaintext key on disk: the vault key is kept in the OS keyring or
    wrapped under a passphrase you type
  - deny by default: run, run --action and the gateway allow only what a
    connection's policy grants
It does not protect against a process running as you:
  - such a process can read keylatch's files and an unlocked keyring
  - the gateway signing key, the token store and the audit salt are files
    your account can read
  - presence is a terminal check, which a determined agent running as you
    can get past
See "Without the broker" in docs/security/threat-model.md.
`

// wslInterop exists on WSL, where Windows programs can be started.
const wslInterop = "proc/sys/fs/binfmt_misc/WSLInterop"

// IsWSL reports whether the Linux host under root is WSL: the kernel names
// Microsoft, or the interop file exists. A container on a WSL host shares that
// kernel but is not WSL, so a container marker overrules both.
func IsWSL(root string) bool {
	for _, marker := range []string{".dockerenv", "run/.containerenv"} {
		if _, err := os.Stat(filepath.Join(root, marker)); err == nil {
			return false
		}
	}
	for _, kernel := range []string{"proc/sys/kernel/osrelease", "proc/version"} {
		if b, err := os.ReadFile(filepath.Join(root, kernel)); err == nil && strings.Contains(strings.ToLower(string(b)), "microsoft") {
			return true
		}
	}
	_, err := os.Stat(filepath.Join(root, wslInterop))
	return err == nil
}

// LinuxPlatform checks that the Linux host under root can run the system
// broker: systemd must be the running init, which it shows by creating
// /run/systemd/system. It returns a *PlatformError when it is not. The check
// takes a root so tests can describe a host; the live check is CheckPlatform.
func LinuxPlatform(root string) error {
	if _, err := os.Stat(filepath.Join(root, "run/systemd/system")); err == nil {
		return nil
	}
	return &PlatformError{Reason: "systemd is not running here", WSL: IsWSL(root)}
}
