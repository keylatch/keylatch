// Package contained runs a command inside a Keylatch sandbox that holds
// placeholders for its secrets; the egress side substitutes the real values
// toward the hosts the connection binds. The child lives in new user,
// mount, PID, IPC, UTS, network and cgroup namespaces with a private root,
// Landlock rules, a seccomp filter and a cgroup leaf. Its only way out of the
// network namespace is a forwarder that reaches the daemon's egress proxy over
// a Unix socket.
//
// The launcher re-executes the keylatch binary twice inside the namespaces:
// first as the namespace's init (mounts, loopback, forwarder, reaping), then
// as a stage that applies the restrictions on one OS thread and replaces itself
// with the target command. The environment travels over an inherited pipe and
// appears only in the target's environment block.
package contained

import (
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"

	"github.com/keylatch/keylatch/internal/redactor"
)

const (
	// DefaultProxyPort is the loopback port the in-namespace forwarder listens on.
	DefaultProxyPort = 3128
	// DefaultHome is the synthetic home directory of the child.
	DefaultHome = "/home/keylatch"
	// EgressSocket is the file name of the daemon's egress socket inside the
	// directory Spec.EgressDir.
	EgressSocket = "egress.sock"
	// MaxUserUID is the highest account a launcher that switches accounts starts
	// a run as (brokerd.DefaultMaxUID); MinUserUID, per platform, the lowest.
	MaxUserUID = 60000
	// EgressMount is where Spec.EgressDir appears inside the sandbox.
	EgressMount = "/run/keylatch"
)

// ErrUnsupported is returned where the sandbox cannot run.
var ErrUnsupported = errors.New("contained: the Keylatch sandbox is not available on this platform")

// Limits bound what a run may consume. Zero values leave a limit unset.
type Limits struct {
	MemoryBytes int64 `json:"memory_bytes,omitempty"`
	PIDs        int   `json:"pids,omitempty"`
	// CPUPercent is a share of one CPU.
	CPUPercent int `json:"cpu_percent,omitempty"`
}

// Winsize is the size of the terminal a PTY run starts with.
type Winsize struct {
	Rows uint16 `json:"rows"`
	Cols uint16 `json:"cols"`
}

// HoneyFile is a decoy credential file.
type HoneyFile struct {
	// Path is relative to the home directory and must stay inside it.
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Spec describes one contained run.
type Spec struct {
	// Argv is the command; Argv[0] is looked up on the PATH in Env, or used as
	// given when it contains a slash.
	Argv []string `json:"argv"`
	// Env is the child's complete environment as NAME=VALUE entries, with
	// placeholders for the secrets. It travels over a pipe.
	Env []string `json:"env"`
	// Dir is the working directory inside the sandbox; it defaults to Project.
	Dir string `json:"dir,omitempty"`
	// Project is the read-write project directory, an absolute real path that
	// appears at the same path inside the sandbox.
	Project string `json:"project"`
	// ProjectDev and ProjectIno identify the directory the caller checked as the
	// project. A launcher that binds the path verifies it still is that directory
	// once bound, so a path swapped for a link in between is refused. Zero where
	// the platform has no such identity.
	ProjectDev uint64 `json:"project_dev,omitempty"`
	ProjectIno uint64 `json:"project_ino,omitempty"`
	// Deny lists host paths no run may mount, the caller's credentials among
	// them. A launcher that resolves the project and the other paths itself
	// (the broker's helper, which cannot see them beforehand) refuses any that,
	// once resolved, is, holds or lies below one of them.
	Deny []string `json:"deny,omitempty"`
	// Scan, when set, has the process that acts as the caller look in the project
	// for what the run wrote, with no value in hand (see redactor.LeadPlan), and
	// report what it found: the Child then answers as a LeakScanner.
	Scan *redactor.LeadPlan `json:"scan,omitempty"`
	// ReadOnly and ReadWrite are further host paths that appear at the same
	// path inside the sandbox. Paths that do not exist are skipped.
	ReadOnly  []string `json:"read_only,omitempty"`
	ReadWrite []string `json:"read_write,omitempty"`
	// Home is the empty tmpfs home directory; it defaults to DefaultHome.
	Home string `json:"home,omitempty"`
	// EgressDir is the host directory holding EgressSocket. It appears at
	// EgressMount. It is empty when EgressFD carries the egress instead.
	EgressDir string `json:"egress_dir,omitempty"`
	// EgressFD is the inherited descriptor of a connection factory: the
	// sandbox's init writes a byte to it for each connection the forwarder
	// needs and receives a connected socket to the egress proxy in return. It
	// replaces EgressDir where the sandbox is started by a helper that cannot
	// open the broker's directories.
	EgressFD int `json:"egress_fd,omitempty"`
	// RootDir is an empty host directory, private to the daemon, on which the
	// new root is assembled.
	RootDir string `json:"root_dir"`
	// ProxyPort is the loopback port of the forwarder; default DefaultProxyPort.
	ProxyPort int `json:"proxy_port,omitempty"`
	// ProxyListener is the forwarder's loopback listener, opened by the caller
	// through LoopbackLauncher on a port of its choice, which is ProxyPort. The
	// launcher closes it when the run ends, and the caller closes it too if the
	// run never started. Nil makes a launcher whose forwarder shares the host's
	// loopback listen on ProxyPort itself.
	ProxyListener net.Listener `json:"-"`
	// Caller is the connection of the user the run is for, which a launcher that
	// starts the run as that user (the broker's helper) reads who the user is
	// from, with the kernel. Nil for a launcher that starts it as the caller's own.
	Caller net.Conn `json:"-"`
	// ProxyToken is the password the child's proxy settings carry, which a
	// forwarder on the host's shared loopback requires of every connection so
	// another account cannot use the run's egress. Empty accepts any connection.
	ProxyToken string `json:"-"`
	// ConnectPorts are further loopback ports the child may connect to.
	ConnectPorts []int `json:"connect_ports,omitempty"`
	// AllowIOUring lifts the default ban on io_uring.
	AllowIOUring bool `json:"allow_io_uring,omitempty"`
	// Honey are decoy credential files written into the empty home before the
	// command starts.
	Honey  []HoneyFile `json:"honey,omitempty"`
	Limits Limits      `json:"limits"`
	TTY    *Winsize    `json:"tty,omitempty"`
}

// Validate checks a Spec and fills in its defaults.
func (s *Spec) Validate() error { return s.validate(true) }

// validate is Validate; needEgress is false for a run whose egress is not the
// concern of the process that starts the sandbox: its forwarder is in the broker.
func (s *Spec) validate(needEgress bool) error {
	if len(s.Argv) == 0 || s.Argv[0] == "" {
		return errors.New("contained: a command is required")
	}
	for _, a := range s.Argv {
		if strings.ContainsRune(a, 0) {
			return errors.New("contained: argv contains a NUL byte")
		}
	}
	if s.Scan != nil {
		if err := s.Scan.Valid(); err != nil {
			return fmt.Errorf("contained: the scan of the project: %w", err)
		}
	}
	for _, e := range s.Env {
		name, _, ok := strings.Cut(e, "=")
		if !ok || name == "" || strings.ContainsRune(e, 0) {
			return fmt.Errorf("contained: malformed environment entry %q", name)
		}
	}
	required := map[string]string{"project": s.Project, "root directory": s.RootDir}
	switch {
	case s.EgressFD != 0 && s.EgressDir != "":
		return errors.New("contained: the egress is either a directory or a descriptor")
	case s.EgressFD < 0:
		return errors.New("contained: the egress descriptor is invalid")
	case s.EgressFD == 0 && needEgress:
		required["egress directory"] = s.EgressDir
	}
	for label, p := range required {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Errorf("contained: the %s must be a clean absolute path", label)
		}
	}
	for _, p := range append(append([]string{s.Dir, s.Home}, s.ReadOnly...), s.ReadWrite...) {
		if p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p) {
			return fmt.Errorf("contained: %q must be a clean absolute path", p)
		}
	}
	for _, h := range s.Honey {
		if h.Path == "" || !filepath.IsLocal(h.Path) {
			return fmt.Errorf("contained: honey file path %q must stay inside the home directory", h.Path)
		}
	}
	if s.Dir == "" {
		s.Dir = s.Project
	}
	if s.Home == "" {
		s.Home = DefaultHome
	}
	if s.ProxyPort == 0 {
		s.ProxyPort = DefaultProxyPort
	}
	for _, p := range append([]int{s.ProxyPort}, s.ConnectPorts...) {
		if p < 1 || p > 65535 {
			return fmt.Errorf("contained: port %d is out of range", p)
		}
	}
	if s.TTY != nil && (s.TTY.Rows == 0 || s.TTY.Cols == 0) {
		s.TTY = &Winsize{Rows: 24, Cols: 80}
	}
	return nil
}

// LeakScanner is a Child whose run was scanned for written values by the process
// that acted as the caller; it answers once the run has ended.
type LeakScanner interface {
	// LeakScan is the scan's report, nil when none was asked for or reported.
	LeakScan() *redactor.LeadReport
}

// Child is a running contained command.
type Child interface {
	// Stdin feeds the child; closing it ends the child's standard input.
	Stdin() io.WriteCloser
	// Stdout is the child's output; for a PTY run it carries stderr too.
	Stdout() io.Reader
	// Stderr is nil for a PTY run.
	Stderr() io.Reader
	// Resize changes the size of the child's terminal.
	Resize(rows, cols uint16) error
	// Signal delivers a signal to the child's process group.
	Signal(sig int) error
	// Kill ends every process of the sandbox.
	Kill()
	// Wait blocks until the sandbox ends and returns the exit status; a child
	// ended by a signal reports 128 plus the signal number.
	Wait() (int, error)
}

// Launcher starts contained children.
type Launcher interface {
	Start(spec Spec) (Child, error)
}

// LoopbackLauncher is implemented by launchers whose forwarder listens on the
// host's own loopback, so concurrent runs need different ports. ListenProxy
// opens a listener on a free port for Spec.ProxyListener. A launcher with a
// network namespace of its own (Linux) has no use for it.
type LoopbackLauncher interface {
	Launcher
	ListenProxy() (net.Listener, error)
}

// Capability is one row of a Report.
type Capability struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Report says what the host lets the sandbox do.
type Report struct {
	Backend string `json:"backend"`
	// Supported means every required capability is present, so the contained runtime runs.
	Supported    bool         `json:"supported"`
	Capabilities []Capability `json:"capabilities"`
}

// Get returns a capability by name.
func (r Report) Get(name string) (Capability, bool) {
	for _, c := range r.Capabilities {
		if c.Name == name {
			return c, true
		}
	}
	return Capability{}, false
}

// Missing lists the required capabilities the host lacks.
func (r Report) Missing() []string {
	var out []string
	for _, c := range r.Capabilities {
		if !c.OK && requiredCapability[c.Name] {
			out = append(out, c.Name+": "+c.Detail)
		}
	}
	return out
}

// requiredCapability names the capabilities without which the contained runtime refuses to run.
// Cgroup limits and the Landlock network rule are reported but optional: the
// namespaces and the seccomp filter already confine the child.
var requiredCapability = map[string]bool{
	"user_namespace":  true,
	"mount_namespace": true,
	"pid_namespace":   true,
	"net_namespace":   true,
	"seccomp":         true,
	"landlock":        true,
	"seatbelt":        true,
	"appcontainer":    true,
	"job_object":      true,
	"sandbox helper":  true,
}
