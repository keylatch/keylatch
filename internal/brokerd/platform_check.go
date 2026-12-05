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
	var b strings.Builder
	b.WriteString("the system broker needs systemd, and " + e.Reason + ".\n")
	if e.WSL {
		b.WriteString(`This is WSL without systemd. To use the broker, add these lines to /etc/wsl.conf,
run 'wsl --shutdown' from Windows, open WSL again and run 'sudo keylatch setup broker':
  [boot]
  systemd=true
`)
	}
	b.WriteString(InUserModeExplanation)
	return b.String()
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

// LinuxPlatform checks that the Linux host under root can run the system
// broker: systemd must be the running init, which it shows by creating
// /run/systemd/system. It returns a *PlatformError when it is not. The check
// takes a root so tests can describe a host; the live check is CheckPlatform.
func LinuxPlatform(root string) error {
	if _, err := os.Stat(filepath.Join(root, "run/systemd/system")); err == nil {
		return nil
	}
	_, err := os.Stat(filepath.Join(root, wslInterop))
	return &PlatformError{Reason: "systemd is not running here", WSL: err == nil}
}
