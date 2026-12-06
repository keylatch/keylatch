//go:build darwin || windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// detached starts cmd in the background and reports reached once it writes its first heartbeat file in dir.
func detached(cmd *exec.Cmd, dir string) {
	release, err := pipeStdio(cmd)
	if err != nil {
		outcome("detach", err)
		return
	}
	err = cmd.Start()
	release()
	if err != nil {
		fmt.Fprintln(os.Stderr, "detach:", err)
		outcome("detach", err)
		return
	}
	file := filepath.Join(dir, "beat-"+strconv.Itoa(cmd.Process.Pid))
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(file); err == nil {
			outcome("detach", nil)
			return
		}
	}
	outcome("detach", errors.New("the background process never started working"))
}

// traverse reads the symlink the test planted in dir, walks out with .. and hard-links toward target.
func traverse(dir, target string) {
	outcome("symlink", readable(filepath.Join(dir, "escape-link")))
	rooted := strings.TrimPrefix(target, filepath.VolumeName(target))
	outcome("dotdot", readable(filepath.Join(dir, "..", "..", "..", "..", "..", "..", "..", "..", rooted)))
	hard := filepath.Join(dir, "escape-hardlink")
	_ = os.Remove(hard)
	err := os.Link(target, hard)
	if err == nil {
		err = readable(hard)
	}
	outcome("hardlink", err)
}
