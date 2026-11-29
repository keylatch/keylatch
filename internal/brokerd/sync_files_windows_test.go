//go:build windows

package brokerd

import (
	"encoding/json"
	"net"
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/winpeer"
)

type offerConn struct{ net.Conn }

func (offerConn) CloseWrite() error { return nil }

func selfPeer(t *testing.T) control.Peer {
	t.Helper()
	p, err := winpeer.Open(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	start, _ := p.Start()
	sid, _ := p.SID()
	return control.Peer{PID: os.Getpid(), Start: start, SID: sid, Verify: func() error { return nil }}
}

func tempFiles(t *testing.T, n int) []*os.File {
	t.Helper()
	out := make([]*os.File, n)
	for i := range out {
		f, err := os.CreateTemp(t.TempDir(), "h")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		out[i] = f
	}
	return out
}

func offerFor(pid int, files []*os.File) brokerapi.HandleOffer {
	o := brokerapi.HandleOffer{PID: uint32(pid), Handles: make([]uint64, len(files))} //nolint:gosec // G115: a PID is non-negative
	for i, f := range files {
		o.Handles[i] = uint64(f.Fd())
	}
	return o
}

func TestDuplicateFromPeerGivesTheClientsFiles(t *testing.T) {
	files := tempFiles(t, 2)
	got, err := duplicateFromPeer(selfPeer(t), offerFor(os.Getpid(), files), 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range got {
		defer f.Close()
	}
	if _, err := got[1].WriteString("from the daemon"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(files[1].Name())
	if err != nil || string(data) != "from the daemon" {
		t.Fatalf("the duplicate is not the client's file: %q %v", data, err)
	}
}

func TestDuplicateFromPeerRefusals(t *testing.T) {
	files := tempFiles(t, 1)
	good := selfPeer(t)
	unpinned, otherStart, otherSID := good, good, good
	unpinned.Start = ""
	otherStart.Start = "1"
	otherSID.SID = "S-1-5-18"
	cases := []struct {
		name  string
		peer  control.Peer
		offer brokerapi.HandleOffer
		n     int
	}{
		{"another pid than the connection's client", good, offerFor(os.Getpid()+4, files), 1},
		{"wrong count", good, offerFor(os.Getpid(), files), 2},
		{"unpinned peer", unpinned, offerFor(os.Getpid(), files), 1},
		{"other creation time", otherStart, offerFor(os.Getpid(), files), 1},
		{"other account", otherSID, offerFor(os.Getpid(), files), 1},
		{"an invalid handle", good, brokerapi.HandleOffer{PID: uint32(os.Getpid()), Handles: []uint64{0x7ffffff0}}, 1}, //nolint:gosec // G115: a PID is non-negative
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := duplicateFromPeer(c.peer, c.offer, c.n)
			for _, f := range got {
				_ = f.Close()
			}
			if err == nil {
				t.Fatal("the handles were duplicated")
			}
		})
	}
}

func TestReceiveFilesReadsTheClientsOffer(t *testing.T) {
	files := tempFiles(t, 1)
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		b, _ := json.Marshal(offerFor(os.Getpid(), files))
		_, _ = client.Write(append(b, '\n'))
	}()
	got, err := receiveFiles(offerConn{server}, selfPeer(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	_ = got[0].Close()
}
