//go:build !darwin && !windows

package brokerd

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
	"slices"
	"strings"
	"time"
)

// systemctlInspector asks systemctl, which talks to the service manager over
// D-Bus, for the properties of a unit and reads its files. It runs as the
// broker's own account, so a program the unit runs has to be readable by that
// account to be pinned.
type systemctlInspector struct {
	run      func(ctx context.Context, args ...string) ([]byte, error)
	readFile func(string) ([]byte, error)
	// hashProgram returns the SHA-256 of a program a unit runs; nil streams it once
	// from a descriptor opened without following a link at its name.
	hashProgram func(path string) (string, error)
}

// hashProgram streams the program through SHA-256 without holding it in memory;
// it opens it as readProgram does and reads it once.
func hashProgram(path string) (string, error) {
	f, resolved, err := openRegular(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("read %s: %w", resolved, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}

func execSystemctl(ctx context.Context, args ...string) ([]byte, error) {
	for _, p := range systemctlPaths {
		if _, err := os.Stat(p); err == nil {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return exec.CommandContext(ctx, p, args...).Output() //nolint:gosec // fixed binary; the unit name was validated by brokerapi
		}
	}
	return nil, errors.New("systemctl was not found")
}

// execProperties are the properties that name a program the unit runs.
var execProperties = []string{"ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost", "ExecCondition"}

// namespaceProperties say that a unit runs in a file system of its own, which the
// broker cannot see, so what it pins is not what the unit runs.
var namespaceProperties = []string{"RootDirectory", "RootImage", "MountImages"}

// execCommand is one command of an Exec property as the manager describes it.
type execCommand struct {
	Path, Argv string
	// IgnoreErrors is a command written with a leading "-": it may fail, and its
	// program may be missing.
	IgnoreErrors bool
}

// parseExecCommands reads the commands of one Exec property, "{ path=P ; argv[]=A
// ; ignore_errors=no ; start_time=... ; status=0/0 }", several of which may follow
// one another. A command starts only where one can: at the beginning or right
// after the end of the one before, so a "}" or a "path=" inside an argument is
// part of the argument and never starts a command. ok is false when the value is
// not made of commands in that form.
func parseExecCommands(value string) (cmds []execCommand, ok bool) {
	const (
		start    = "{ path="
		argvTag  = " ; argv[]="
		ignore   = " ; ignore_errors="
		nextCmd  = " } { path="
		endOfVal = " }"
	)
	value = strings.TrimSpace(value)
	for value != "" {
		rest, found := strings.CutPrefix(value, start)
		if !found {
			return nil, false
		}
		path, rest, found := strings.Cut(rest, argvTag)
		if !found || path == "" || strings.Contains(path, " ; ") {
			return nil, false
		}
		argv, rest, found := strings.Cut(rest, ignore)
		if !found {
			return nil, false
		}
		// What follows runs to the end of this command: the start of the next one,
		// or the end of the value.
		var tail string
		if i := strings.Index(rest, nextCmd); i >= 0 {
			tail, value = rest[:i], "{ path="+rest[i+len(nextCmd):]
		} else if body, ok := strings.CutSuffix(strings.TrimRight(rest, " "), endOfVal); ok {
			tail, value = body, ""
		} else {
			return nil, false
		}
		flag, _, _ := strings.Cut(tail, " ;")
		cmds = append(cmds, execCommand{Path: path, Argv: argv, IgnoreErrors: strings.TrimSpace(flag) == "yes"})
	}
	return cmds, len(cmds) > 0
}

// programsClosed is the check that a program, and every directory above it, belongs
// to root and cannot be written by a group or others: such a program is replaced by
// a package and by nobody else, so it is not pinned for the commands around the main
// one; a routine package upgrade would otherwise keep a service from its secret.
var programsClosed = func(path string) bool { return verifyRootClosed(path, "/") == nil }

func (s systemctlInspector) Inspect(ctx context.Context, scope string, owner uint32, unit string) (UnitInfo, error) {
	run, read := s.run, s.readFile
	if run == nil {
		run = execSystemctl
	}
	if read == nil {
		read = os.ReadFile
	}
	hash := s.hashProgram
	if hash == nil {
		hash = hashProgram
	}
	props := append([]string{"Transient", "FragmentPath", "DropInPaths", "PrivateMounts"}, execProperties...)
	props = append(props, namespaceProperties...)
	args := []string{"show", "--no-pager", "-p", strings.Join(props, ","), "--", unit}
	if scope == "user" {
		args = append([]string{"--user", fmt.Sprintf("--machine=%d@.host", owner)}, args...)
	}
	out, err := run(ctx, args...)
	if err != nil {
		return UnitInfo{}, fmt.Errorf("the service manager did not describe %s: %w", unit, err)
	}
	var info UnitInfo
	seen := false
	var (
		mainCmds, otherCmds []execCommand
		isolated            []string
	)
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch {
		case k == "Transient":
			info.Transient, seen = v == "yes", true
		case k == "FragmentPath":
			info.FragmentPath = v
		case k == "DropInPaths":
			info.DropIns = strings.Fields(v)
		case k == "PrivateMounts":
			if v == "yes" {
				isolated = append(isolated, k+"=yes")
			}
		case slices.Contains(namespaceProperties, k):
			if v != "" {
				isolated = append(isolated, k+"="+v)
			}
		case slices.Contains(execProperties, k):
			cmds, ok := parseExecCommands(v)
			if strings.TrimSpace(v) != "" && !ok {
				// A command the inspector cannot read is not pinned: fail closed.
				return UnitInfo{}, fmt.Errorf("%s: %s is set, but its commands could not be read: %q", unit, k, v)
			}
			if k == "ExecStart" {
				mainCmds = append(mainCmds, cmds...)
			} else {
				otherCmds = append(otherCmds, cmds...)
			}
		}
	}
	if !seen {
		return UnitInfo{}, fmt.Errorf("the service manager reported no Transient property for %s", unit)
	}
	if len(isolated) > 0 {
		return UnitInfo{}, fmt.Errorf("%s runs in a file system of its own (%s), which the broker cannot see, so what it would pin is not what the unit runs: it cannot be enrolled", unit, strings.Join(isolated, ", "))
	}
	// Only the program and its arguments are the unit's ExecStart; the rest of the
	// manager's description of a running command changes with every restart.
	var normalized []string
	for _, c := range mainCmds {
		normalized = append(normalized, "{ path="+c.Path+" ; argv[]="+c.Argv+" }")
	}
	info.ExecStart = strings.Join(normalized, " ")
	h := sha256.New()
	for _, p := range append([]string{info.FragmentPath}, info.DropIns...) {
		if p == "" {
			continue
		}
		body, err := read(p)
		if err != nil {
			return UnitInfo{}, fmt.Errorf("read %s: %w", p, err)
		}
		fmt.Fprintf(h, "%d:%s%d:", len(p), p, len(body))
		h.Write(body)
	}
	// Every program of ExecStart is pinned, all of its lines. The commands around
	// it (ExecStartPre and the rest) are pinned only when a user could replace
	// them: a program of root's in a directory only root writes changes with a
	// package, and the unit file already says which it is.
	type pending struct {
		path string
		must bool
	}
	var want []pending
	for _, c := range mainCmds {
		want = append(want, pending{c.Path, !c.IgnoreErrors})
	}
	for _, c := range otherCmds {
		if programsClosed(c.Path) {
			continue
		}
		want = append(want, pending{c.Path, !c.IgnoreErrors})
	}
	seenPath := map[string]bool{}
	for _, w := range want {
		if seenPath[w.path] {
			continue
		}
		seenPath[w.path] = true
		if !filepath.IsAbs(w.path) {
			return UnitInfo{}, fmt.Errorf("%s runs %q, which is not an absolute path", unit, w.path)
		}
		if !w.must {
			if _, err := os.Lstat(w.path); errors.Is(err, os.ErrNotExist) {
				continue // a command written with a leading "-" whose program is not there
			}
		}
		sum, err := hash(w.path)
		if err != nil {
			return UnitInfo{}, fmt.Errorf("read the program %s runs (%s): %w", unit, w.path, err)
		}
		info.Programs = append(info.Programs, ProgramPin{Path: w.path, SHA256: sum})
	}
	slices.SortFunc(info.Programs, func(a, b ProgramPin) int { return strings.Compare(a.Path, b.Path) })
	for _, pin := range info.Programs {
		fmt.Fprintf(h, "%d:%s%d:%s", len(pin.Path), pin.Path, len(pin.SHA256), pin.SHA256)
	}
	// A unit must run a program that can be pinned: with none, nothing is pinned.
	for _, c := range mainCmds {
		for _, pin := range info.Programs {
			if pin.Path == c.Path && info.BinaryPath == "" {
				info.BinaryPath, info.BinarySHA256 = pin.Path, pin.SHA256
			}
		}
	}
	if info.BinaryPath == "" {
		return UnitInfo{}, fmt.Errorf("%s has no ExecStart program that could be pinned, so it cannot be enrolled", unit)
	}
	info.SHA256 = hex.EncodeToString(h.Sum(nil))
	return info, nil
}
