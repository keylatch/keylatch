package onboardsys

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/onboarding"
)

// brokerInstallTimeout bounds the install, which waits for the person to answer
// the operating system's password prompt.
const brokerInstallTimeout = 5 * time.Minute

// BrokerInstalled reports whether the system broker is running here.
func (s *System) BrokerInstalled() bool { return s.installed() }

// BrokerPlatformError returns why this machine cannot run the broker, or nil.
func (s *System) BrokerPlatformError() error {
	if s.BrokerPlatform == nil {
		return nil
	}
	return s.BrokerPlatform()
}

// InstallBroker installs the system broker. The operating system asks the person
// for permission: a polkit dialog on Linux, the administrator prompt on macOS
// and the UAC prompt on Windows. The installer runs from a program only the
// administrator can change, so the prompt never runs code the user's own
// account could have replaced.
func (s *System) InstallBroker(ctx context.Context) error {
	if err := s.BrokerPlatformError(); err != nil {
		return onboarding.ErrBrokerUnavailable.With(err)
	}
	if s.BrokerInstalled() {
		return nil
	}
	if err := s.beginInstall(); err != nil {
		return err
	}
	declined := true
	defer func() { s.endInstall(declined) }()
	if s.CLIPath == nil {
		return onboarding.ErrBrokerInstallFailed.With(errors.New("no keylatch program is bundled with this app"))
	}
	exe, err := s.CLIPath()
	if err != nil {
		return onboarding.ErrBrokerInstallFailed.With(err)
	}
	self, ok := s.trusted(exe)
	if !ok {
		return onboarding.ErrBrokerInstallFailed.With(fmt.Errorf("%s can be changed by other users, so it is not run with administrator rights", exe))
	}
	ctx, cancel := context.WithTimeout(ctx, brokerInstallTimeout)
	defer cancel()
	if err := s.elevate(ctx, self); err != nil {
		return onboarding.ErrBrokerInstallFailed.With(err)
	}
	if !s.BrokerInstalled() {
		return onboarding.ErrBrokerInstallFailed.With(errors.New("the install finished but the broker is not running"))
	}
	declined = false
	return nil
}

// brokerCooldown is how long a failed or declined install blocks the next one,
// so the permission prompt cannot be raised again and again.
const brokerCooldown = time.Minute

// beginInstall lets one install wait for its prompt at a time, and none right
// after one failed.
func (s *System) beginInstall() error {
	s.installMu.Lock()
	defer s.installMu.Unlock()
	if s.installing {
		return onboarding.ErrBrokerBusy
	}
	if !s.declinedAt.IsZero() && s.clock().Sub(s.declinedAt) < brokerCooldown {
		return onboarding.ErrBrokerCooldown
	}
	s.installing = true
	return nil
}

func (s *System) endInstall(failed bool) {
	s.installMu.Lock()
	defer s.installMu.Unlock()
	s.installing = false
	if failed {
		s.declinedAt = s.clock()
	} else {
		s.declinedAt = time.Time{}
	}
}

// ElevateExeVar carries the program path to the elevation helper, which reads it
// as data; the path never becomes part of a script's text.
const ElevateExeVar = "KEYLATCH_SETUP_EXE"

// WindowsElevateScript starts the program in ElevateExeVar elevated, waits for
// it and exits with its exit code, so a failed install is a failed command.
const WindowsElevateScript = "$ErrorActionPreference = 'Stop'; " +
	"$p = Start-Process -FilePath $env:" + ElevateExeVar + " -ArgumentList 'setup','broker' -Verb RunAs -Wait -PassThru; " +
	"exit $p.ExitCode"

// The variables that carry the macOS root script and what it checks, as data.
const (
	macScriptVar = "KEYLATCH_SETUP_ROOT"
	macDigestVar = "KEYLATCH_SETUP_SHA256"
	macReqVar    = "KEYLATCH_SETUP_REQUIREMENT"
)

// macAppleScript runs the root script with the program, its digest and its
// signing requirement as arguments; none of them is part of any script's text.
const macAppleScript = `do shell script "/bin/sh -c " & quoted form of (system attribute "` + macScriptVar + `") & " sh " & ` +
	`quoted form of (system attribute "` + ElevateExeVar + `") & " " & quoted form of (system attribute "` + macDigestVar + `") & ` +
	`" " & quoted form of (system attribute "` + macReqVar + `") with administrator privileges`

// macRootScript runs as root. The program the person's account could still
// replace between the check and this moment is not run: it is copied into a
// directory only root can enter, compared with the digest taken when the request
// was made, checked against the signing requirement when the build is signed,
// and only the copy is run and then removed.
const macRootScript = `set -eu
unset TMPDIR
umask 077
src=$1; want=$2; req=$3
dir=$(/usr/bin/mktemp -d /var/tmp/keylatch-install.XXXXXX)
trap '/bin/rm -rf "$dir"' EXIT
/bin/cp "$src" "$dir/keylatch"
got=$(/usr/bin/shasum -a 256 "$dir/keylatch" | /usr/bin/cut -d' ' -f1)
if [ "$got" != "$want" ]; then echo "the keylatch program changed after it was checked" >&2; exit 1; fi
if [ -n "$req" ]; then /usr/bin/codesign --verify --strict -R="$req" "$dir/keylatch" || { echo "the keylatch program does not carry the expected signature" >&2; exit 1; }; fi
/bin/chmod 0700 "$dir/keylatch"
PATH=/usr/sbin:/usr/bin:/sbin:/bin "$dir/keylatch" setup broker
`

// Elevation says how the install talks to the person asking for it.
type Elevation struct {
	// Terminal reports that standard input is a person's terminal, where sudo's
	// password prompt can be answered. The app has none.
	Terminal bool
}

// ElevateBrokerInstall runs `<exe> setup broker` with administrator rights
// through the operating system's own prompt. exe must have passed
// TrustedExecutable. The tool that asks for the rights is found at its fixed
// system path, never through PATH, and its own path is checked the same way; the
// child gets a fixed environment, not the caller's.
func ElevateBrokerInstall(ctx context.Context, exe string, e Elevation) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		ps := SystemPowerShell()
		if ps == "" {
			return errors.New("PowerShell is not available to ask for administrator rights")
		}
		cmd = exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", WindowsElevateScript) //nolint:gosec // a fixed system path and a script that holds no input
		cmd.Env = ElevatedEnv(exe)
	case "darwin":
		return elevateOnMac(ctx, exe)
	default:
		tool, args := "/usr/bin/pkexec", []string{exe, "setup", "broker"}
		if _, ok := TrustedExecutable(tool); !ok {
			sudo := SystemSudo()
			if sudo == "" || !e.Terminal {
				return errors.New("pkexec is not installed, so there is no way to ask for administrator rights")
			}
			tool, args = sudo, []string{"-k", exe, "setup", "broker"}
		}
		cmd = exec.CommandContext(ctx, tool, args...) //nolint:gosec // a fixed system path; exe passed the trusted check
		cmd.Env = ElevatedEnv(exe)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, lastLine(string(out)))
	}
	return nil
}

func elevateOnMac(ctx context.Context, exe string) error {
	const osascript = "/usr/bin/osascript"
	if _, ok := TrustedExecutable(osascript); !ok {
		return errors.New("osascript is not where macOS keeps it, so there is no way to ask for administrator rights")
	}
	digest, err := fileDigest(exe)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, osascript, "-e", macAppleScript) //nolint:gosec // a fixed system path and fixed script text
	cmd.Env = append(ElevatedEnv(exe),
		ElevateExeVar+"="+exe, macScriptVar+"="+macRootScript, macDigestVar+"="+digest, macReqVar+"="+signingRequirement(ctx, exe))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, lastLine(string(out)))
	}
	return nil
}

// signingRequirement returns the designated requirement of exe when its
// signature is valid, and "" for an unsigned build, which has nothing to check.
func signingRequirement(ctx context.Context, exe string) string {
	const codesign = "/usr/bin/codesign"
	if exec.CommandContext(ctx, codesign, "--verify", "--strict", exe).Run() != nil { //nolint:gosec // a fixed system path
		return ""
	}
	out, err := exec.CommandContext(ctx, codesign, "-d", "-r-", exe).CombinedOutput() //nolint:gosec // a fixed system path
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if req, ok := strings.CutPrefix(line, "designated => "); ok {
			return strings.TrimSpace(req)
		}
	}
	return ""
}

func fileDigest(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // the program the person is installing
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// resolveExecutable returns the absolute, symlink-free path of exe.
func resolveExecutable(exe string) (string, error) {
	abs, err := filepath.Abs(exe)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}
