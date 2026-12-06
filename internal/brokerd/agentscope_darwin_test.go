//go:build darwin && cgo

package brokerd

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The PID version in the audit token the kernel attaches to a socket peer is
// the one libproc reports for the same process.
func TestPeerTokenVersionMatchesLibproc(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan *net.UnixConn, 1)
	go func() {
		c, _ := l.AcceptUnix()
		accepted <- c
	}()
	client, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	if server == nil {
		t.Fatal("no connection accepted")
	}
	defer server.Close()
	tok, err := darwinSystem{}.PeerToken(server)
	if err != nil {
		t.Fatal(err)
	}
	info, err := newProcTable().Info(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if tok.pid() != os.Getpid() || tok.pidVersion() != info.Version {
		t.Fatalf("token pid %d version %d; libproc version %d", tok.pid(), tok.pidVersion(), info.Version)
	}
}

func TestLibprocTableReadsThisProcess(t *testing.T) {
	tbl := newProcTable()
	self, err := tbl.Info(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if self.PPID != os.Getppid() || self.Start == 0 {
		t.Fatalf("self = %+v, parent %d", self, os.Getppid())
	}
	again, err := tbl.Info(os.Getpid())
	if err != nil || again != self {
		t.Fatalf("a second read differs: %+v, %+v, %v", again, self, err)
	}
	// The start time agrees with the one the peer identification reads.
	proc, err := darwinSystem{}.Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := parseMacStart(proc.Start); err != nil || got != self.Start {
		t.Fatalf("start %d from libproc, %q from sysctl (%v)", self.Start, proc.Start, err)
	}
}

func TestLibprocTableTellsAGoneProcess(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := newProcTable().Info(cmd.Process.Pid); err == nil {
		t.Fatal("an exited process was read")
	}
}

func TestLibprocTableSeesAChild(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	i, err := newProcTable().Info(cmd.Process.Pid)
	if err != nil || i.PPID != os.Getpid() {
		t.Fatalf("child = %+v, %v", i, err)
	}
}

// TestBinariesImportNoPrivateSymbols builds the daemon and the CLI and checks
// that neither imports a private symbol such as responsibility_get_pid_responsible_for_pid.
func TestBinariesImportNoPrivateSymbols(t *testing.T) {
	dir := t.TempDir()
	for _, pkg := range []string{"keylatchd", "keylatch"} {
		bin := filepath.Join(dir, pkg)
		build := exec.Command("go", "build", "-o", bin, "github.com/keylatch/keylatch/cmd/"+pkg)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", pkg, err, out)
		}
		syms, err := exec.Command("go", "tool", "nm", bin).CombinedOutput()
		if err != nil {
			t.Fatalf("nm %s: %v\n%s", pkg, err, syms)
		}
		if !strings.Contains(string(syms), "proc_pidinfo") && pkg == "keylatchd" {
			t.Errorf("%s does not import proc_pidinfo, so the walk is not what was built", pkg)
		}
		for _, line := range strings.Split(string(syms), "\n") {
			if strings.Contains(line, "responsibility_") {
				t.Errorf("%s imports a private symbol: %s", pkg, strings.TrimSpace(line))
			}
		}
	}
}
