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
	"strings"
	"time"
)

// systemctlInspector asks systemctl, which talks to the service manager over
// D-Bus, for the properties of a unit and reads its files.
type systemctlInspector struct {
	run      func(ctx context.Context, args ...string) ([]byte, error)
	readFile func(string) ([]byte, error)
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
	info.SHA256 = hex.EncodeToString(h.Sum(nil))
	return info, nil
}
