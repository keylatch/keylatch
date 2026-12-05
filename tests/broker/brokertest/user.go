//go:build broker

package brokertest

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
)

// User is an account commands run as. The macOS and Windows runner accounts are
// administrators, so the suite creates real standard users there; on Linux the
// runner account is already unprivileged and is used as is.
type User struct {
	Name     string
	Password string
	Home     string
	self     bool

	grantOnce sync.Once
	grantErr  error
}

func newPassword() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b) + "Aa1!"
}

// createUser makes a standard (non-admin) account.
func createUser(name string) (*User, error) {
	u := &User{Name: name, Password: newPassword()}
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		fmt.Printf("::add-mask::%s\n", u.Password)
	}
	var cmds [][]string
	switch runtime.GOOS {
	case "windows":
		u.Home = `C:\Users\` + name
		// /y answers the confirmation net asks for when a password is longer
		// than 14 characters, which would otherwise fail without a console.
		cmds = [][]string{{"net", "user", name, u.Password, "/add", "/y"}}
	case "darwin":
		u.Home = "/Users/" + name
		// sysadminctl records the home but leaves the directory to the first
		// login; createhomedir makes it now, owned by the account.
		cmds = [][]string{{"sysadminctl", "-addUser", name, "-password", u.Password, "-home", u.Home}, {"createhomedir", "-c", "-u", name}}
	default:
		u.Home = "/home/" + name
		cmds = [][]string{{"useradd", "-m", "-s", "/bin/sh", name}}
	}
	for _, c := range cmds {
		if res, err := priv(c[0], c[1:]...); err != nil || res.Code != 0 {
			return nil, fmt.Errorf("create user %s: %v %s", name, err, firstLine(res.Output()))
		}
	}
	return u, nil
}

func deleteUser(u *User) {
	if u == nil || u.self {
		return
	}
	switch runtime.GOOS {
	case "windows":
		_, _ = priv("net", "user", u.Name, "/delete")
	case "darwin":
		_, _ = priv("sysadminctl", "-deleteUser", u.Name)
	default:
		_, _ = priv("userdel", "-r", u.Name)
	}
}

func selfUser() *User {
	cur, err := user.Current()
	name, home := "runner", os.TempDir()
	if err == nil {
		name, home = cur.Username, cur.HomeDir
	}
	return &User{Name: name, Home: home, self: true}
}

// minimalEnv is the allow-listed environment of a command run as a user: the
// runner's own variables (tokens, secrets) never reach it.
func minimalEnv(cfgDir string, home string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home, "USERPROFILE=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"KEYLATCH_CONFIG_DIR=" + cfgDir,
		// The user's own store is the file backend, which needs this opt-in in
		// every keylatch process that opens it, adopt included.
		backend.AllowUnsupportedEnv + "=file",
	}
	for _, k := range []string{"SystemRoot", "LANG"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// consoleStdin, as the stdin of a Windows run, gives the command the console
// of its window instead of a file.
const consoleStdin = "\x00console"

// runAs runs a command as u with env. stdin is the command's input, or
// consoleStdin for the console of a Windows command's window.
func (u *User) runAs(env []string, stdin, name string, args ...string) (Result, error) {
	return u.runAsIn("", env, stdin, name, args...)
}

// runAsIn is runAs with dir as the command's working directory when it is set.
func (u *User) runAsIn(dir string, env []string, stdin, name string, args ...string) (Result, error) {
	if dir != "" && runtime.GOOS != "windows" {
		name, args = "sh", append([]string{"-c", `cd "$1" && shift && exec "$@"`, "sh", dir, name}, args...)
		dir = ""
	}
	switch {
	case u.self:
		return execCmd(env, stdin, name, args...)
	case runtime.GOOS == "windows":
		return u.runWindows(dir, env, stdin, name, args...)
	}
	full := append([]string{"-n", "-u", u.Name, "-H", "env", "-i"}, env...)
	full = append(full, name)
	full = append(full, args...)
	return execCmd(os.Environ(), stdin, "sudo", full...)
}

// runWindows starts the command under the account's credentials through
// PowerShell, because Go has no CreateProcessWithLogon wrapper. Output goes
// through files in a directory every account can write; stdin goes through one
// too, redirected into the command.
func (u *User) runWindows(workDir string, env []string, stdin, name string, args ...string) (Result, error) {
	dir := `C:\Users\Public\kltest`
	if err := os.MkdirAll(dir, 0o777); err != nil {
		return Result{}, err
	}
	// The account writes its output files here, so it needs modify rights that
	// the Public folder's inherited access does not promise. The grant is made
	// once: runs that start together do not rewrite the folder's access while
	// each other's commands are being started from it.
	u.grantOnce.Do(func() {
		if res, err := execCmd(os.Environ(), "", "icacls", dir, "/grant", u.Name+":(OI)(CI)M"); err != nil || res.Code != 0 {
			u.grantErr = fmt.Errorf("grant %s on %s: %v %s", u.Name, dir, err, firstLine(res.Output()))
		}
	})
	if u.grantErr != nil {
		return Result{}, u.grantErr
	}
	tag := newPassword()[:8]
	outF, errF := filepath.Join(dir, tag+".out"), filepath.Join(dir, tag+".err")
	defer os.Remove(outF)
	defer os.Remove(errF)
	// CreateProcessWithLogonW, behind Start-Process -Credential, refuses a
	// command line over 1024 characters with "The parameter is incorrect", so
	// the environment and the command go into a batch file and the command line
	// only names it. In a batch file a literal % is written %%.
	batchEscape := func(v string) string { return strings.ReplaceAll(v, "%", "%%") }
	lines := []string{"@echo off"}
	for _, kv := range env {
		// A quote or a line break would end the set line early.
		if strings.ContainsAny(kv, "\"\r\n") {
			return Result{}, fmt.Errorf("environment entry %q cannot be set from a batch file", strings.SplitN(kv, "=", 2)[0])
		}
		lines = append(lines, fmt.Sprintf(`set "%s"`, batchEscape(kv)))
	}
	quoted := []string{`"` + batchEscape(name) + `"`}
	for _, a := range args {
		quoted = append(quoted, `"`+batchEscape(strings.ReplaceAll(a, `"`, `""`))+`"`)
	}
	command := strings.Join(quoted, " ")
	if stdin == consoleStdin {
		// The console Start-Process opens for the batch: what a command that
		// needs a terminal reads from.
		command += " < CON"
	} else if stdin != "" {
		inF := filepath.Join(dir, tag+".in")
		if err := os.WriteFile(inF, []byte(stdin), 0o644); err != nil { //nolint:gosec // G306: the account must read it; it is removed right after the run
			return Result{}, err
		}
		defer func() { _ = os.Remove(inF) }()
		command += ` < "` + inF + `"`
	}
	if workDir != "" {
		lines = append(lines, `cd /d "`+batchEscape(workDir)+`"`)
	}
	lines = append(lines, command, "exit /b %ERRORLEVEL%")
	batch := filepath.Join(dir, tag+".cmd")
	if err := os.WriteFile(batch, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o644); err != nil { //nolint:gosec // G306: the account must read it; it is removed right after the run
		return Result{}, err
	}
	defer func() { _ = os.Remove(batch) }()
	line := `"` + batch + `"`
	ps := fmt.Sprintf(`$s = ConvertTo-SecureString $env:KLPW -AsPlainText -Force
$c = New-Object System.Management.Automation.PSCredential('%s', $s)
$p = Start-Process -FilePath cmd.exe -ArgumentList '/c', '%s' -Credential $c -Wait -PassThru -WorkingDirectory '%s' -RedirectStandardOutput '%s' -RedirectStandardError '%s'
exit $p.ExitCode`, u.Name, strings.ReplaceAll(line, "'", "''"), dir, outF, errF)
	res, err := execCmd(append(os.Environ(), "KLPW="+u.Password), "", "powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
	if err != nil {
		return res, err
	}
	o, _ := os.ReadFile(outF)
	e, _ := os.ReadFile(errF)
	return Result{Stdout: string(o), Stderr: res.Stderr + string(e), Code: res.Code}, nil
}

// freshConfigDir returns an empty, user-owned configuration directory. keylatch
// refuses to keep its audit log under a directory others can read, so on Linux
// and macOS it is 0700.
func (u *User) freshConfigDir(t *testing.T) string {
	t.Helper()
	if u.self {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatalf("restrict %s: %v", dir, err)
		}
		return dir
	}
	dir := filepath.Join(u.Home, ".kltest-"+newPassword()[:8])
	if runtime.GOOS == "windows" {
		res, err := priv("cmd", "/c", "mkdir", dir)
		if err != nil || res.Code != 0 {
			t.Fatalf("create %s: %v %s", dir, err, firstLine(res.Output()))
		}
		// The account's own profile grants nobody else access, and keylatch
		// refuses a keyring others can read: the directory keeps no inherited
		// entries, only the account's, the system's and the administrators'.
		res, err = priv("icacls", dir, "/inheritance:r", "/grant:r", u.Name+":(OI)(CI)F", "/grant:r", "SYSTEM:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F")
		if err != nil || res.Code != 0 {
			t.Fatalf("restrict %s: %v %s", dir, err, firstLine(res.Output()))
		}
		return dir
	}
	for _, c := range [][]string{{"mkdir", "-p", dir}, {"chmod", "700", dir}, {"chown", u.Name, dir}} {
		if res, err := priv(c[0], c[1:]...); err != nil || res.Code != 0 {
			t.Fatalf("prepare %s: %v %s", dir, err, firstLine(res.Output()))
		}
	}
	return dir
}

// runAsQuiet runs a command as the user and ignores how it ends, for cleanups.
func (u *User) runAsQuiet(name string, args ...string) error {
	_, err := u.runAs(nil, "", name, args...)
	return err
}
