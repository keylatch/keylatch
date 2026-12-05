//go:build !darwin && !windows

package brokerd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// systemctlInspector asks systemctl, which talks to the service manager over
// D-Bus, for the properties of a unit and reads its files.
type systemctlInspector struct {
	run      func(ctx context.Context, args ...string) ([]byte, error)
	readFile func(string) ([]byte, error)
	// hashProgram returns the SHA-256 of the program a unit's ExecStart runs; nil
	// reads it once from a descriptor opened without following a link.
	hashProgram func(path string) (string, error)
}

// hashProgramFile reads the program once, through a descriptor that follows no
// link at the file itself, and hashes exactly those bytes.
func hashProgramFile(path string) (string, error) {
	img, err := readProgram(path)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(img.sum[:]), nil
}

// execProgram is the program of a systemd ExecStart property, "{ path=/bin/x ;
// argv[]=... }"; "" when the unit has none.
func execProgram(execStart string) string {
	_, rest, ok := strings.Cut(execStart, "path=")
	if !ok {
		return ""
	}
	if end := strings.Index(rest, " ;"); end >= 0 {
		rest = rest[:end]
	}
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "}"))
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
		hash = hashProgramFile
	}
	args := []string{"show", "--no-pager", "-p", "Transient,FragmentPath,DropInPaths,ExecStart", "--", unit}
	if scope == "user" {
		args = append([]string{"--user", fmt.Sprintf("--machine=%d@.host", owner)}, args...)
	}
	out, err := run(ctx, args...)
	if err != nil {
		return UnitInfo{}, fmt.Errorf("the service manager did not describe %s: %w", unit, err)
	}
	var info UnitInfo
	seen := false
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "Transient":
			info.Transient, seen = v == "yes", true
		case "FragmentPath":
			info.FragmentPath = v
		case "DropInPaths":
			info.DropIns = strings.Fields(v)
		case "ExecStart":
			info.ExecStart = v
		}
	}
	if !seen {
		return UnitInfo{}, fmt.Errorf("the service manager reported no Transient property for %s", unit)
	}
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
	// The program the unit runs is pinned too: a unit file that is unchanged runs
	// whatever is at its ExecStart path, and that file can be replaced.
	if prog := execProgram(info.ExecStart); prog != "" {
		if !filepath.IsAbs(prog) {
			return UnitInfo{}, fmt.Errorf("%s runs %q, which is not an absolute path", unit, prog)
		}
		sum, err := hash(prog)
		if err != nil {
			return UnitInfo{}, fmt.Errorf("read the program %s runs (%s): %w", unit, prog, err)
		}
		info.BinaryPath, info.BinarySHA256 = prog, sum
		fmt.Fprintf(h, "%d:%s%d:%s", len(prog), prog, len(sum), sum)
	}
	info.SHA256 = hex.EncodeToString(h.Sum(nil))
	return info, nil
}
