//go:build windows

package brokerd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/control"
)

// maxHandleOffer bounds the line that carries the client's handle values.
const maxHandleOffer = 4 << 10

// receiveFiles takes n handles from the client. The client sends its process id
// and the handle values; the daemon duplicates them out of the client process.
// It does so only for the process that holds the connection: the id must equal
// the connection's client, whose creation time and account the daemon re-reads
// from the opened process. A blocked read of a duplicated handle cannot be
// cut short, so the handles must be disk files, which never block.
func receiveFiles(conn control.Conn, peer control.Peer, n int) ([]*os.File, error) {
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	line, err := readOfferLine(conn)
	if err != nil {
		return nil, fmt.Errorf("receive handles: %w", err)
	}
	var offer brokerapi.HandleOffer
	if err := json.Unmarshal(line, &offer); err != nil {
		return nil, errors.New("the handle offer is malformed")
	}
	return duplicateFromPeer(peer, offer, n)
}

func readOfferLine(conn control.Conn) ([]byte, error) {
	var line []byte
	one := make([]byte, 1)
	for len(line) <= maxHandleOffer {
		if _, err := conn.Read(one); err != nil {
			return nil, err
		}
		if one[0] == '\n' {
			return line, nil
		}
		line = append(line, one[0])
	}
	return nil, errors.New("the handle offer is too large")
}

func duplicateFromPeer(peer control.Peer, offer brokerapi.HandleOffer, n int) ([]*os.File, error) {
	if len(offer.Handles) != n {
		return nil, errors.New("the client sent the wrong number of handles")
	}
	if peer.PID <= 0 || int64(offer.PID) != int64(peer.PID) {
		return nil, errors.New("the handles come from a process other than the connection's client")
	}
	if peer.Start == "" || peer.SID == "" {
		return nil, errors.New("the connection's client was not pinned")
	}
	if peer.Verify != nil {
		if err := peer.Verify(); err != nil {
			return nil, err
		}
	}
	proc, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, offer.PID)
	if err != nil {
		return nil, fmt.Errorf("open the client process: %w", err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	if err := checkPinned(proc, peer); err != nil {
		return nil, err
	}
	files := make([]*os.File, 0, n)
	closeAll := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}
	self := windows.CurrentProcess()
	for i, v := range offer.Handles {
		var dup windows.Handle
		if err := windows.DuplicateHandle(proc, windows.Handle(v), self, &dup, handleAccess(i), false, 0); err != nil { //nolint:gosec // G115: a handle value is a small non-negative number
			closeAll()
			return nil, fmt.Errorf("duplicate handle %d out of the client: %w", i, err)
		}
		if t, err := windows.GetFileType(dup); err != nil || t != windows.FILE_TYPE_DISK {
			_ = windows.CloseHandle(dup)
			closeAll()
			return nil, errors.New("a handle the client sent is not a file")
		}
		files = append(files, os.NewFile(uintptr(dup), fmt.Sprintf("sync-handle-%d", i)))
	}
	return files, nil
}

// handleAccess is the access the daemon takes for handle i. The handles come in
// pairs, the existing env file and then the empty file the daemon fills, so the
// daemon gets read access to the first and read and write access to the
// second, whatever more the client holds.
func handleAccess(i int) uint32 {
	if i%2 == 0 {
		return windows.FILE_GENERIC_READ
	}
	return windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE
}

// checkPinned confirms that the opened process is the one identified when the
// client connected: same creation time and same account.
func checkPinned(proc windows.Handle, peer control.Peer) error {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(proc, &created, &exited, &kernel, &user); err != nil {
		return err
	}
	if strconv.FormatUint(uint64(created.HighDateTime)<<32|uint64(created.LowDateTime), 10) != peer.Start {
		return errors.New("the client process is not the one that connected")
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer func() { _ = tok.Close() }()
	u, err := tok.GetTokenUser()
	if err != nil {
		return err
	}
	if u.User.Sid.String() != peer.SID {
		return errors.New("the client process runs as another account")
	}
	return nil
}
