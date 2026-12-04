//go:build broker

package brokertest

import (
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
			s(true, "launchctl", "bootout", "system/dev.keylatch.broker"),
			s(true, "launchctl", "bootout", "system/dev.keylatch.authz"),
			s(true, "launchctl", "bootout", "system/dev.keylatch.sandbox"),
			// A job still being unloaded keeps its sockets, and a socket removed
			// while it is gets made again: wait for every job to be gone first.
			s(false, "sh", "-c", brokerd.MacUnloadWait),
			s(false, "rm", "-f", "/Library/LaunchDaemons/dev.keylatch.broker.plist", "/Library/LaunchDaemons/dev.keylatch.authz.plist",
				"/Library/LaunchDaemons/dev.keylatch.sandbox.plist", "/var/run/dev.keylatch.broker.sock", "/var/run/dev.keylatch.authz.sock", "/var/run/dev.keylatch.sandbox.sock"),
			s(true, "security", "authorizationdb", "remove", "dev.keylatch.presence"),
			// The device root is a file under the state directory, which the _keylatch account owns.
			s(false, "rm", "-rf", "/var/db/keylatch", "/usr/local/libexec/keylatch", "/usr/local/bin/keylatch"),
			// A device root a signed build kept in the System keychain.
			s(true, "security", "delete-generic-password", "-s", "dev.keylatch.broker.root", "/Library/Keychains/System.keychain"),
			s(true, "dscl", ".", "-delete", "/Users/_keylatch"),
			s(true, "dscl", ".", "-delete", "/Groups/_keylatch"),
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
