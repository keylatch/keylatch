//go:build unix

package brokerd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkdirs(t *testing.T, root string, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLinuxPlatformNeedsRunningSystemd(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "run/systemd/system")
	if err := LinuxPlatform(root); err != nil {
		t.Fatalf("a host running systemd = %v", err)
	}

	// An installed systemd that is not the running init (OpenRC, runit, a
	// container) does not create /run/systemd/system.
	root = t.TempDir()
	mkdirs(t, root, "usr/lib/systemd/system", "run")
	err := LinuxPlatform(root)
	var pe *PlatformError
	if !errors.As(err, &pe) || !errors.Is(err, ErrNoSystemd) || pe.WSL {
		t.Fatalf("a host without running systemd = %#v", err)
	}
	msg := err.Error()
	for _, want := range []string{
		"the system broker needs systemd, and systemd is not running here.",
		"in-user mode",
		"It does not protect against a process running as you",
		"threat-model.md",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the explanation lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "wsl.conf") {
		t.Errorf("a host that is not WSL is told about wsl.conf:\n%s", msg)
	}
}

func TestLinuxPlatformOnWSLNamesTheSetting(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "proc/sys/fs/binfmt_misc")
	if err := os.WriteFile(filepath.Join(root, wslInterop), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	err := LinuxPlatform(root)
	var pe *PlatformError
	if !errors.As(err, &pe) || !pe.WSL {
		t.Fatalf("WSL without systemd = %#v", err)
	}
	for _, want := range []string{"/etc/wsl.conf", "[boot]\n  systemd=true", "wsl --shutdown", "Until then keylatch runs in in-user mode."} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the WSL explanation lacks %q:\n%s", want, err)
		}
	}

	mkdirs(t, root, "run/systemd/system")
	if err := LinuxPlatform(root); err != nil {
		t.Fatalf("WSL with systemd = %v", err)
	}
}

func TestIsWSL(t *testing.T) {
	write := func(root, name, content string) {
		t.Helper()
		mkdirs(t, root, filepath.Dir(name))
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"ordinary Linux", map[string]string{"proc/sys/kernel/osrelease": "6.8.0-generic\n"}, false},
		{"kernel name", map[string]string{"proc/sys/kernel/osrelease": "5.15.153.1-microsoft-standard-WSL2\n"}, true},
		{"proc version", map[string]string{"proc/version": "Linux version 5.15 (Microsoft@Microsoft.com)"}, true},
		{"interop file", map[string]string{wslInterop: ""}, true},
		{"container on a WSL host", map[string]string{"proc/sys/kernel/osrelease": "5.15-microsoft-standard-WSL2", ".dockerenv": ""}, false},
		{"podman on a WSL host", map[string]string{"proc/sys/kernel/osrelease": "5.15-microsoft-standard-WSL2", "run/.containerenv": ""}, false},
	}
	for _, tc := range cases {
		root := t.TempDir()
		for name, content := range tc.files {
			write(root, name, content)
		}
		if got := IsWSL(root); got != tc.want {
			t.Errorf("%s: IsWSL = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Without systemd the install refuses with the explanation before anything
// else, even before asking for root: sudo would not help.
func TestInstallRefusesWithoutSystemd(t *testing.T) {
	for _, euid := range []int{0, 1000} {
		in, r, root := newInstaller(t)
		in.Euid = func() int { return euid }
		if err := os.RemoveAll(filepath.Join(root, "run/systemd")); err != nil {
			t.Fatal(err)
		}
		res, err := in.Install(context.Background())
		if !errors.Is(err, ErrNoSystemd) || errors.Is(err, ErrNotRoot) || !strings.Contains(err.Error(), InUserModeExplanation) {
			t.Fatalf("euid %d: install without systemd = %v", euid, err)
		}
		if len(res.Written) != 0 || len(r.calls) != 0 {
			t.Fatalf("euid %d: a refused install wrote %v and ran %v", euid, res.Written, r.calls)
		}
		entries, _ := os.ReadDir(filepath.Join(root, "etc"))
		if len(entries) != 0 {
			t.Fatalf("euid %d: a refused install left files under etc: %v", euid, entries)
		}
	}
}
