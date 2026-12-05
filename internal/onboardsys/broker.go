package onboardsys

import (
	"context"
	"errors"
	"fmt"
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
	return nil
}

// elevateEnvVar carries the program path to the elevation helper, which reads it
// as data; the path never becomes part of a script's text.
const elevateEnvVar = "KEYLATCH_SETUP_EXE"

// elevateInstall runs `<exe> setup broker` with administrator rights through the
// operating system's own prompt.
func elevateInstall(ctx context.Context, exe string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		const script = "$ErrorActionPreference = 'Stop'; " +
			"$p = Start-Process -FilePath $env:" + elevateEnvVar + " -ArgumentList 'setup','broker' -Verb RunAs -Wait -PassThru; " +
			"exit $p.ExitCode"
		ps, err := exec.LookPath("powershell.exe")
		if err != nil {
			return errors.New("PowerShell is not available to ask for administrator rights")
		}
		cmd = exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", script) //nolint:gosec // the script holds no input; the path is in the environment
	case "darwin":
		const script = `do shell script (quoted form of (system attribute "` + elevateEnvVar + `")) & " setup broker" with administrator privileges`
		cmd = exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script) //nolint:gosec // the script holds no input; the path is in the environment
	default:
		pk, err := exec.LookPath("pkexec")
		if err != nil {
			return errors.New("pkexec is not installed, so there is no way to ask for administrator rights")
		}
		cmd = exec.CommandContext(ctx, pk, exe, "setup", "broker") //nolint:gosec // exe passed the trusted check
	}
	cmd.Env = append(minimalEnv(), elevateEnvVar+"="+exe)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, lastLine(string(out)))
	}
	return nil
}

// minimalEnv is what the elevation helper gets of the caller's environment.
func minimalEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "SystemRoot", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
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
