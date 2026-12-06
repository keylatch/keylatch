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

// execCommands returns the commands of one Exec property, each as its path and
// argument vector only. The rest of a command's description (start and exit time,
// pid, status) changes whenever the unit restarts and is not part of what the unit
// is.
func execCommands(value string) (paths, normalized []string) {
	for rest := value; ; {
		_, after, ok := strings.Cut(rest, "path=")
		if !ok {
			return paths, normalized
		}
		path, tail, _ := strings.Cut(after, " ;")
		path = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(path), "}"))
		argv := ""
		if _, a, ok := strings.Cut(tail, "argv[]="); ok {
			argv, _, _ = strings.Cut(a, " ;")
			argv = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(argv), "}"))
		}
		paths = append(paths, path)
		normalized = append(normalized, "{ path="+path+" ; argv[]="+argv+" }")
		// The next command, if the property holds more than one, starts after this one's end.
		if end := strings.Index(after, "}"); end >= 0 {
			rest = after[end:]
		} else {
			return paths, normalized
		}
	}
}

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
		mainPaths, allPaths []string
		mainCommands        []string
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
			paths, normalized := execCommands(v)
			if strings.TrimSpace(v) != "" && len(paths) == 0 {
				// A command the inspector cannot read is not pinned: fail closed.
				return UnitInfo{}, fmt.Errorf("%s: %s is set, but no program path could be read from it: %q", unit, k, v)
			}
			allPaths = append(allPaths, paths...)
			if k == "ExecStart" {
				mainPaths, mainCommands = paths, normalized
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
	info.ExecStart = strings.Join(mainCommands, " ")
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
	// Every program the unit runs is pinned too: a unit file that is unchanged runs
	// whatever is at those paths, and the files can be replaced.
	slices.Sort(allPaths)
	allPaths = slices.Compact(allPaths)
	for _, prog := range allPaths {
		if !filepath.IsAbs(prog) {
			return UnitInfo{}, fmt.Errorf("%s runs %q, which is not an absolute path", unit, prog)
		}
		sum, err := hash(prog)
		if err != nil {
			return UnitInfo{}, fmt.Errorf("read the program %s runs (%s): %w", unit, prog, err)
		}
		info.Programs = append(info.Programs, ProgramPin{Path: prog, SHA256: sum})
		fmt.Fprintf(h, "%d:%s%d:%s", len(prog), prog, len(sum), sum)
	}
	if len(mainPaths) > 0 {
		for _, pin := range info.Programs {
			if pin.Path == mainPaths[0] {
				info.BinaryPath, info.BinarySHA256 = pin.Path, pin.SHA256
			}
		}
	}
	info.SHA256 = hex.EncodeToString(h.Sum(nil))
	return info, nil
}
