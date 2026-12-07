//go:build windows

package childstore

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/winpeer"
	"github.com/keylatch/keylatch/internal/winpipe"
)

// pipePrefix starts the name of every store pipe.
const pipePrefix = `\\.\pipe\keylatch-childstore-`

// Pair returns the broker's connection and the file to give the child.
//
// The two ends are a named pipe with a random name and a single instance. The
// broker connects the child's end itself, before anything else can, so the
// pipe is busy for every other process and its name opens nothing. The pipe's
// access list names only the broker's own account, which the child runs
// under. The child's end is not inheritable; the process that starts the
// child marks it inheritable for the moment of the start and lists it as the
// one handle the child inherits (see Inheritable).
func Pair() (net.Conn, *os.File, error) {
	sid, err := winpeer.Self()
	if err != nil {
		return nil, nil, fmt.Errorf("childstore: read the broker's account: %w", err)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, nil, fmt.Errorf("childstore: %w", err)
	}
	name := pipePrefix + hex.EncodeToString(id[:])
	ln, err := winpipe.ListenMax(name, "D:P(A;;GA;;;"+sid+")", 1)
	if err != nil {
		return nil, nil, fmt.Errorf("childstore: %w", err)
	}
	defer func() { _ = ln.Close() }()
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, nil, fmt.Errorf("childstore: %w", err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("childstore: connect the child's end: %w", err)
	}
	conn, err := ln.Accept()
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("childstore: %w", err)
	}
	return conn, os.NewFile(uintptr(h), "childstore-child"), nil
}

// Inheritable marks the handle of f inheritable and returns the function that
// makes it private again. A caller holds it only around the start of the one
// child that lists the handle; any process started in between that lists no
// handles still inherits nothing from it.
func Inheritable(f *os.File) (restore func(), err error) {
	h := windows.Handle(f.Fd())
	if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		return nil, fmt.Errorf("childstore: %w", err)
	}
	return func() { _ = windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, 0) }, nil
}

// markPrivate makes an inherited handle non-inheritable, so the tools this
// process starts never receive a way to read the partition.
func markPrivate(h int) {
	_ = windows.SetHandleInformation(windows.Handle(h), windows.HANDLE_FLAG_INHERIT, 0) //nolint:gosec // G115: a handle value is a small non-negative number
}

// pipeConn is the child's end of the store pipe. The child asks one question at
// a time, so the plain blocking handle needs no deadlines.
type pipeConn struct{ *os.File }

func (pipeConn) LocalAddr() net.Addr  { return pipeAddr{} }
func (pipeConn) RemoteAddr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "keylatch-broker-store" }

// connFromDescriptor wraps the pipe handle the broker passed. It refuses a
// handle that is not one of the broker's store pipes, so a stale or stray value
// (a variable a grandchild inherited, a handle this process never received)
// never reads another object.
func connFromDescriptor(h int) (net.Conn, error) {
	handle := windows.Handle(h) //nolint:gosec // G115: a handle value is a small non-negative number
	if t, err := windows.GetFileType(handle); err != nil || t != windows.FILE_TYPE_PIPE {
		return nil, errors.New("the handle is not a pipe")
	}
	name, err := pipeName(handle)
	if err != nil || !strings.HasPrefix(`\\.\pipe`+name, pipePrefix) {
		return nil, errors.New("the handle is not the broker's store pipe")
	}
	return pipeConn{os.NewFile(uintptr(handle), "keylatch-broker-store")}, nil
}

// pipeName reads the name of the pipe behind a handle, with its leading
// backslash.
func pipeName(h windows.Handle) (string, error) {
	buf := make([]byte, 4+2*512)
	if err := windows.GetFileInformationByHandleEx(h, windows.FileNameInfo, &buf[0], uint32(len(buf))); err != nil {
		return "", err
	}
	n := binary.LittleEndian.Uint32(buf) / 2
	units := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[4])), n)
	return windows.UTF16ToString(units), nil
}
