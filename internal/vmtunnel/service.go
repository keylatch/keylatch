package vmtunnel

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Service is the background program that holds the tunnel to one VM.
type Service struct {
	// Name is the VM's name.
	Name string
	// Argv is the ssh command, starting with its absolute path.
	Argv []string
}

// Manager installs a Service so it starts at login and restarts when it
// ends, and says whether it is running.
type Manager interface {
	Install(Service) error
	// Remove stops and deletes the service of a VM; none is not an error.
	Remove(name string) error
	Active(name string) (bool, error)
}

// CtlFunc runs the service manager's command (systemctl --user or launchctl).
// Tests replace it, so they never talk to the real service manager.
type CtlFunc func(args ...string) ([]byte, error)

func (s Service) check() error {
	if !ValidName(s.Name) || len(s.Argv) == 0 || !filepath.IsAbs(s.Argv[0]) {
		return errors.New("the tunnel service is not valid")
	}
	for _, a := range s.Argv {
		if a == "" || strings.ContainsAny(a, "%$\"'\\ \t\r\n;") {
			return errors.New("the tunnel command has a character that is not safe in a service file")
		}
	}
	return nil
}

// Systemd manages a user unit.
type Systemd struct {
	// Dir is the user unit directory.
	Dir string
	Ctl CtlFunc
}

// UnitName is the unit of one VM.
func UnitName(name string) string { return "keylatch-vm-" + name + ".service" }

// Unit renders the user unit.
func (s Service) Unit() (string, error) {
	if err := s.check(); err != nil {
		return "", err
	}
	return `[Unit]
Description=Keylatch tunnel to ` + s.Name + `

[Service]
Type=simple
ExecStart=` + strings.Join(s.Argv, " ") + `
Restart=always
RestartSec=10
NoNewPrivileges=yes
PrivateTmp=yes
LockPersonality=yes
RestrictRealtime=yes

[Install]
WantedBy=default.target
`, nil
}

// Install writes the unit, then enables and restarts it.
func (m Systemd) Install(s Service) error {
	unit, err := s.Unit()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(m.Dir, UnitName(s.Name)), []byte(unit), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", UnitName(s.Name)}, {"restart", UnitName(s.Name)}} {
		if out, err := m.Ctl(args...); err != nil {
			return fmt.Errorf("systemctl %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Remove stops and disables the unit and deletes its file.
func (m Systemd) Remove(name string) error {
	file := filepath.Join(m.Dir, UnitName(name))
	if _, err := os.Stat(file); err != nil {
		return nil //nolint:nilerr // nothing to remove
	}
	_, _ = m.Ctl("disable", "--now", UnitName(name))
	if err := os.Remove(file); err != nil {
		return err
	}
	_, _ = m.Ctl("daemon-reload")
	return nil
}

// Active reports whether the unit is running.
func (m Systemd) Active(name string) (bool, error) {
	out, _ := m.Ctl("is-active", UnitName(name))
	return strings.TrimSpace(string(out)) == "active", nil
}

// Launchd manages a LaunchAgent.
type Launchd struct {
	// Dir is ~/Library/LaunchAgents; Logs is ~/Library/Logs.
	Dir, Logs string
	Ctl       CtlFunc
}

// Label is the LaunchAgent of one VM.
func Label(name string) string { return "io.keylatch.vm." + name }

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// Plist renders the LaunchAgent.
func (m Launchd) Plist(s Service) (string, error) {
	if err := s.check(); err != nil {
		return "", err
	}
	var args strings.Builder
	for _, a := range s.Argv {
		args.WriteString("        <string>" + xmlText(a) + "</string>\n")
	}
	log := xmlText(filepath.Join(m.Logs, "keylatch-vm-"+s.Name+".log"))
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>` + Label(s.Name) + `</string>
    <key>ProgramArguments</key>
    <array>
` + args.String() + `    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>ThrottleInterval</key><integer>10</integer>
    <key>StandardOutPath</key><string>` + log + `</string>
    <key>StandardErrorPath</key><string>` + log + `</string>
</dict>
</plist>
`, nil
}

// Install writes the plist and (re)loads it.
func (m Launchd) Install(s Service) error {
	plist, err := m.Plist(s)
	if err != nil {
		return err
	}
	file := filepath.Join(m.Dir, Label(s.Name)+".plist")
	if err := os.MkdirAll(m.Dir, 0o755); err != nil { //nolint:gosec // LaunchAgents is the standard 0755 directory
		return err
	}
	if err := writeFile(file, []byte(plist), 0o644); err != nil {
		return err
	}
	if _, err := m.Ctl("list", Label(s.Name)); err == nil {
		_, _ = m.Ctl("unload", file)
	}
	if out, err := m.Ctl("load", "-w", file); err != nil {
		return fmt.Errorf("launchctl load: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Remove unloads the agent and deletes its file.
func (m Launchd) Remove(name string) error {
	file := filepath.Join(m.Dir, Label(name)+".plist")
	if _, err := os.Stat(file); err != nil {
		return nil //nolint:nilerr // nothing to remove
	}
	_, _ = m.Ctl("unload", file)
	return os.Remove(file)
}

// Active reports whether the agent has a running process.
func (m Launchd) Active(name string) (bool, error) {
	out, err := m.Ctl("list", Label(name))
	return err == nil && bytes.Contains(out, []byte(`"PID"`)), nil
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".keylatch-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
