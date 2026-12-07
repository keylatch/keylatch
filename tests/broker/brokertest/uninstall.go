//go:build broker

package brokertest

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/keylatch/keylatch/internal/brokerd"
)

// step is one uninstall command. A tolerant step may fail because there is
// nothing left to remove; any other failure fails the run in CI.
type step struct {
	argv     []string
	tolerant bool
	// do is the step when it is Go code.
	do func() error
}

// privRunner runs a command as root, as the product's uninstall runs its own, so
// the product's wait can be used on the host.
type privRunner struct{}

func (privRunner) Run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	res, err := priv(name, args...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return []byte(res.Output()), fmt.Errorf("%s: exit %d", name, res.Code)
	}
	return []byte(res.Output()), nil
}

func execIn(dir string, env []string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func uninstallCommands() []step {
	s := func(tolerant bool, argv ...string) step { return step{argv: argv, tolerant: tolerant} }
	switch runtime.GOOS {
	case "darwin":
		return []step{
			s(true, "/bin/launchctl", "bootout", "system/dev.keylatch.broker"),
			s(true, "/bin/launchctl", "bootout", "system/dev.keylatch.authz"),
			s(true, "/bin/launchctl", "bootout", "system/dev.keylatch.sandbox"),
			// A job still being unloaded keeps its sockets, and a socket removed
			// while it is gets made again: wait for every job to be gone first.
			{do: func() error { return brokerd.WaitUnloaded(context.Background(), privRunner{}) }},
			s(false, "/bin/rm", "-f", "/Library/LaunchDaemons/dev.keylatch.broker.plist", "/Library/LaunchDaemons/dev.keylatch.authz.plist",
				"/Library/LaunchDaemons/dev.keylatch.sandbox.plist", "/var/run/dev.keylatch.broker.sock", "/var/run/dev.keylatch.authz.sock", "/var/run/dev.keylatch.sandbox.sock"),
			s(true, "/usr/bin/security", "authorizationdb", "remove", "dev.keylatch.presence"),
			// The device root is a file under the state directory, which the _keylatch account owns.
			s(false, "/bin/rm", "-rf", "/var/db/keylatch", "/usr/local/libexec/keylatch", "/usr/local/bin/keylatch"),
			// A device root a signed build kept in the System keychain.
			s(true, "/usr/bin/security", "delete-generic-password", "-s", "dev.keylatch.broker.root", "/Library/Keychains/System.keychain"),
			s(true, "/usr/bin/dscl", ".", "-delete", "/Users/_keylatch"),
			s(true, "/usr/bin/dscl", ".", "-delete", "/Groups/_keylatch"),
		}
	case "windows":
		pd := winRoot("ProgramData")
		rm := func(dir string) step {
			// The state directory's DACL excludes administrators: take it back first.
			ps := fmt.Sprintf(`if (Test-Path '%[1]s') { takeown /f '%[1]s' /r /d y | Out-Null; icacls '%[1]s' /grant 'Administrators:F' /t | Out-Null; Remove-Item -Recurse -Force '%[1]s' }`, dir)
			return s(false, "powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
		}
		return []step{
			s(true, "powershell", "-NoProfile", "-NonInteractive", "-Command",
				`$s = Get-Service keylatch -ErrorAction SilentlyContinue; if ($s) { Stop-Service keylatch -Force; $s.WaitForStatus('Stopped','00:00:30') }`),
			s(true, "sc.exe", "stop", "keylatch-prompt"),
			s(true, "sc.exe", "delete", "keylatch-prompt"),
			s(true, "sc.exe", "stop", "keylatch-sandbox"),
			s(true, "sc.exe", "delete", "keylatch-sandbox"),
			s(true, "sc.exe", "delete", "keylatch"),
			s(true, "certutil", "-csp", "Microsoft Software Key Storage Provider", "-delkey", "KeylatchDeviceRoot"),
			s(true, "certutil", "-csp", "Microsoft Platform Crypto Provider", "-delkey", "KeylatchDeviceRoot"),
			rm(filepath.Join(pd, "keylatch")),
			rm(filepath.Join(pd, "keylatch-admin")),
			rm(windowsInstallDir()),
		}
	}
	return []step{
		s(true, "systemctl", "disable", "--now", "keylatchd.socket", "keylatchd.service", "keylatch-sandbox.socket", "keylatch-sandbox.service"),
		s(false, "rm", "-f", "/etc/systemd/system/keylatchd.service", "/etc/systemd/system/keylatchd.socket",
			"/etc/systemd/system/keylatch-sandbox.service", "/etc/systemd/system/keylatch-sandbox.socket",
			"/usr/lib/sysusers.d/keylatch.conf", "/usr/share/polkit-1/actions/dev.keylatch.policy",
			"/etc/keylatch/root.cred", "/usr/bin/keylatch", "/usr/bin/keylatchd"),
		s(false, "rm", "-rf", "/var/lib/keylatch"),
		s(true, "systemctl", "daemon-reload"),
		s(true, "userdel", "keylatch"),
	}
}
