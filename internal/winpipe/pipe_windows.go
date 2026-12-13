//go:build windows

package winpipe

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"
)

var (
	kernel32            = windows.NewLazySystemDLL("kernel32.dll")
	procClientSessionID = kernel32.NewProc("GetNamedPipeClientSessionId")
	procWaitNamedPipe   = kernel32.NewProc("WaitNamedPipeW")
	advapi32            = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonate     = advapi32.NewProc("ImpersonateNamedPipeClient")
	errClosed           = net.ErrClosed
)

const (
	pipeBufferSize = 64 << 10
	flushTimeout   = 5 * time.Second
	// closeWait bounds how long CloseWhenRead waits for the client to close
	// its end.
	closeWait = 2 * time.Second
)

// Conn is one end of a named pipe. Reads and writes use overlapped I/O, so a
// blocked read does not hold up a write on the same handle, and deadlines and
// Close cancel a pending operation.
type Conn struct {
	h windows.Handle
	// mu is held shared by every operation and exclusively by Close, which
	// closes the handle only after the operations have left.
	mu     sync.RWMutex
	closed atomic.Bool

	rmu, wmu sync.Mutex
	// rov and wov are the OVERLAPPED of the pending read and write. The
	// kernel writes an operation's result into its OVERLAPPED when it
	// completes, after the call that started it has returned, so they live
	// on the heap, which does not move, and never on a goroutine stack, which
	// moves when it grows.
	rov, wov      *windows.Overlapped
	rev, wev      windows.Handle // completion events
	rwake, wwake  windows.Handle // set when a deadline changes or the conn closes
	rdl, wdl      atomic.Int64   // deadlines as unix nanoseconds, 0 for none
	local, remote addr
	// accepted is when the server saw the client connect, as a FILETIME
	// count; 0 on a client-side connection.
	accepted uint64
}

// Accepted is when the server saw the client connect, as a FILETIME count.
// The client's process was created before then, so a process created after
// it that holds the client's pid is another process.
func (c *Conn) Accepted() uint64 { return c.accepted }

// Handle returns the pipe handle, which is valid until the connection is
// closed. It is for naming the connection to a process that duplicates it, not
// for I/O: the connection owns the handle.
func (c *Conn) Handle() windows.Handle { return c.h }

type addr string

func (addr) Network() string  { return "pipe" }
func (a addr) String() string { return string(a) }

func newConn(h windows.Handle, name string) (*Conn, error) {
	c := &Conn{h: h, local: addr(name), remote: addr(name), rov: new(windows.Overlapped), wov: new(windows.Overlapped)}
	var err error
	for _, p := range []*windows.Handle{&c.rev, &c.wev, &c.rwake, &c.wwake} {
		if *p, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
			c.releaseEvents()
			_ = windows.CloseHandle(h)
			return nil, err
		}
	}
	return c, nil
}

func (c *Conn) releaseEvents() {
	for _, e := range []windows.Handle{c.rev, c.wev, c.rwake, c.wwake} {
		if e != 0 {
			_ = windows.CloseHandle(e)
		}
	}
}

// ClientProcess returns the process id and logon session of the client of a
// server-side connection.
func (c *Conn) ClientProcess() (pid, session uint32, err error) {
	if err := windows.GetNamedPipeClientProcessId(c.h, &pid); err != nil {
		return 0, 0, err
	}
	r, _, e := procClientSessionID.Call(uintptr(c.h), uintptr(unsafe.Pointer(&session)))
	if r == 0 {
		return 0, 0, e
	}
	return pid, session, nil
}

// ClientSID returns the account SID of the client's token, read by impersonating
// the client at identification level on the calling thread and reverting before
// it returns. Unlike a process lookup by pid it cannot name another process. The
// server must have read from the pipe first, or Windows refuses to impersonate.
func (c *Conn) ClientSID() (string, error) {
	sid, _, err := c.ClientToken()
	return sid, err
}

// ErrDenyOnlyUser means the user SID of a token only denies access, as in a
// restricted token, so it does not name the account.
var ErrDenyOnlyUser = errors.New("winpipe: the token's user SID is for deny only")

// ClientToken is ClientSID with the SIDs of the token's enabled groups as well.
// A SID that only denies access, the user SID included, is not counted.
func (c *Conn) ClientToken() (string, []string, error) {
	sid, groups, _, err := c.ClientTokenSession()
	return sid, groups, err
}

// ClientTokenSession is ClientToken with the terminal session the token
// belongs to. A client may connect with any token it holds, so this names who
// the client claims to be, which the caller checks against its process.
func (c *Conn) ClientTokenSession() (string, []string, uint32, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed.Load() {
		return "", nil, 0, errClosed
	}
	runtime.LockOSThread()
	if r, _, e := procImpersonate.Call(uintptr(c.h)); r == 0 {
		runtime.UnlockOSThread()
		return "", nil, 0, e
	}
	defer func() {
		// A thread that could not revert stays locked, so it ends with the
		// goroutine instead of returning to the pool while impersonating.
		if windows.RevertToSelf() == nil {
			runtime.UnlockOSThread()
		}
	}()
	th := windows.CurrentThread()
	var tok windows.Token
	if err := windows.OpenThreadToken(th, windows.TOKEN_QUERY, true, &tok); err != nil {
		return "", nil, 0, err
	}
	defer func() { _ = tok.Close() }()
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", nil, 0, err
	}
	if user.User.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 {
		return "", nil, 0, ErrDenyOnlyUser
	}
	g, err := tok.GetTokenGroups()
	if err != nil {
		return "", nil, 0, err
	}
	var groups []string
	for _, e := range g.AllGroups() {
		if e.Attributes&windows.SE_GROUP_ENABLED != 0 && e.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			groups = append(groups, e.Sid.String())
		}
	}
	var session uint32
	var n uint32
	if err := windows.GetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&session)), uint32(unsafe.Sizeof(session)), &n); err != nil {
		return "", nil, 0, err
	}
	return user.User.Sid.String(), groups, session, nil
}

// OwnerSID returns the owner of the pipe a connection is open on. A client can
// read it with no right on the server's process; another account that creates
// a pipe of the same name first cannot make the owner a SID it does not hold.
func (c *Conn) OwnerSID() (string, error) {
	sd, err := winsec.GetSecurityInfo(c.h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return "", err
	}
	if owner == nil {
		return "", errors.New("winpipe: the pipe has no owner")
	}
	return owner.String(), nil
}

// ServerProcess returns the process id of the server of a client-side connection.
func (c *Conn) ServerProcess() (uint32, error) {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(c.h, &pid); err != nil {
		return 0, err
	}
	return pid, nil
}

func (c *Conn) io(read bool, b []byte) (int, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed.Load() {
		return 0, errClosed
	}
	mu, ov, ev, wake, dl := &c.wmu, c.wov, c.wev, c.wwake, &c.wdl
	if read {
		mu, ov, ev, wake, dl = &c.rmu, c.rov, c.rev, c.rwake, &c.rdl
	}
	mu.Lock()
	defer mu.Unlock()
	if len(b) == 0 {
		return 0, nil
	}
	if d := dl.Load(); d != 0 && time.Now().UnixNano() >= d {
		return 0, os.ErrDeadlineExceeded
	}
	_ = windows.ResetEvent(ev)
	_ = windows.ResetEvent(wake)
	*ov = windows.Overlapped{HEvent: ev}
	// The kernel fills or drains b after this call returns, so b must not
	// move until the operation is over: pinning it keeps it in place, and
	// makes a caller's buffer a heap one.
	var pin runtime.Pinner
	pin.Pin(&b[0])
	defer pin.Unpin()
	var n uint32
	var err error
	if read {
		err = windows.ReadFile(c.h, b, &n, ov)
	} else {
		err = windows.WriteFile(c.h, b, &n, ov)
	}
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		n, err = c.wait(ov, ev, wake, dl)
	}
	return int(n), mapErr(err, read)
}

// wait blocks until the operation completes, the deadline passes, or Close
// cancels it.
func (c *Conn) wait(ov *windows.Overlapped, ev, wake windows.Handle, dl *atomic.Int64) (uint32, error) {
	for {
		timeout := uint32(windows.INFINITE)
		if d := dl.Load(); d != 0 {
			left := time.Until(time.Unix(0, d))
			if left <= 0 {
				return c.cancel(ov, os.ErrDeadlineExceeded)
			}
			timeout = uint32(min(left.Milliseconds()+1, int64(windows.INFINITE-1)))
		}
		which, err := windows.WaitForMultipleObjects([]windows.Handle{ev, wake}, false, timeout)
		if err != nil {
			return c.cancel(ov, err)
		}
		switch which {
		case windows.WAIT_OBJECT_0:
			var n uint32
			err := windows.GetOverlappedResult(c.h, ov, &n, false)
			return n, err
		case windows.WAIT_OBJECT_0 + 1:
			if c.closed.Load() {
				return c.cancel(ov, errClosed)
			}
			_ = windows.ResetEvent(wake)
		}
		// A timeout loops back to the deadline check.
	}
}

// cancel aborts the pending operation and reports how much of it completed.
func (c *Conn) cancel(ov *windows.Overlapped, reason error) (uint32, error) {
	_ = windows.CancelIoEx(c.h, ov)
	var n uint32
	_ = windows.GetOverlappedResult(c.h, ov, &n, true)
	return n, reason
}

func mapErr(err error, read bool) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, windows.ERROR_BROKEN_PIPE), errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED), errors.Is(err, windows.ERROR_NO_DATA):
		if read {
			return io.EOF
		}
		return io.ErrClosedPipe
	case errors.Is(err, windows.ERROR_OPERATION_ABORTED):
		return errClosed
	}
	return err
}

// Read implements net.Conn.
func (c *Conn) Read(b []byte) (int, error) { return c.io(true, b) }

// Write implements net.Conn. It writes all of b or returns an error.
func (c *Conn) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n, err := c.io(false, b)
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		b = b[n:]
	}
	return total, nil
}

// Close implements net.Conn.
func (c *Conn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	_ = windows.CancelIoEx(c.h, nil)
	_ = windows.SetEvent(c.rwake)
	_ = windows.SetEvent(c.wwake)
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = windows.DisconnectNamedPipe(c.h)
	err := windows.CloseHandle(c.h)
	c.releaseEvents()
	return err
}

// CloseWrite ends the stream. A pipe has no half-close, so this lets the peer
// read what was written, then closes the whole connection.
func (c *Conn) CloseWrite() error {
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		c.mu.RLock()
		defer c.mu.RUnlock()
		if !c.closed.Load() {
			_ = windows.FlushFileBuffers(c.h)
		}
	}()
	select {
	case <-flushed:
	case <-time.After(flushTimeout):
	}
	return c.Close()
}

// CloseWhenRead ends a request and its reply: it closes the connection once
// the client has read the reply. Disconnecting a pipe discards whatever the
// client has not read yet, and the flush in CloseWrite does not always hold
// the disconnect back until then, so the server waits, at most closeWait, for
// the client to close its end, which a client does once it has its reply.
// Anything the client still sends meanwhile is discarded. A connection that
// carries a stream ends with CloseWrite instead.
func (c *Conn) CloseWhenRead() error {
	_ = c.SetReadDeadline(time.Now().Add(closeWait))
	var b [512]byte
	for {
		if _, err := c.Read(b[:]); err != nil {
			break
		}
	}
	return c.CloseWrite()
}

// LocalAddr implements net.Conn.
func (c *Conn) LocalAddr() net.Addr { return c.local }

// RemoteAddr implements net.Conn.
func (c *Conn) RemoteAddr() net.Addr { return c.remote }

// SetDeadline implements net.Conn.
func (c *Conn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func deadlineValue(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

// SetReadDeadline implements net.Conn.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.rdl.Store(deadlineValue(t))
	c.poke(c.rwake)
	return nil
}

// SetWriteDeadline implements net.Conn.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.wdl.Store(deadlineValue(t))
	c.poke(c.wwake)
	return nil
}

// poke wakes a pending operation so it re-reads its deadline.
func (c *Conn) poke(wake windows.Handle) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.closed.Load() {
		_ = windows.SetEvent(wake)
	}
}

// Listener accepts clients on a named pipe.
type Listener struct {
	name string
	max  uint32 // most instances the pipe may have; 0 for no limit
	sa   *windows.SecurityAttributes
	sd   *windows.SECURITY_DESCRIPTOR

	mu     sync.Mutex
	next   windows.Handle // the instance waiting for the next client
	first  bool
	closed bool
	stop   windows.Handle
}

// Listen creates the pipe at name (\\.\pipe\...) with the security descriptor
// sddl. The first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE, so
// the call fails when another process already owns the name.
func Listen(name, sddl string) (*Listener, error) { return ListenMax(name, sddl, 0) }

// ListenMax is Listen for a pipe that may have at most maxInstances instances
// (0 for no limit). With 1 the listener accepts exactly one client and creates
// no replacement instance, so once that client is connected the pipe is busy
// for every other process.
func ListenMax(name, sddl string, maxInstances uint32) (*Listener, error) {
	sd, err := winsec.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	l := &Listener{
		name:  name,
		max:   maxInstances,
		sd:    sd,
		sa:    &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd},
		first: true,
	}
	if l.stop, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		return nil, err
	}
	if l.next, err = l.instance(); err != nil {
		_ = windows.CloseHandle(l.stop)
		return nil, err
	}
	return l, nil
}

func (l *Listener) instance() (windows.Handle, error) {
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if l.first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	p, err := windows.UTF16PtrFromString(l.name)
	if err != nil {
		return 0, err
	}
	instances := l.max
	if instances == 0 {
		instances = windows.PIPE_UNLIMITED_INSTANCES
	}
	h, err := windows.CreateNamedPipe(p, flags,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		instances, pipeBufferSize, pipeBufferSize, 0, l.sa)
	if err != nil {
		return 0, err
	}
	l.first = false
	return h, nil
}

// Accept waits for the next client.
func (l *Listener) Accept() (*Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, errClosed
	}
	h := l.next
	if h == 0 {
		l.mu.Unlock()
		return nil, errClosed
	}
	if l.max == 1 {
		l.next = 0
	} else {
		// The replacement exists before this client is served, so there is
		// never a moment without an instance for the next client to find.
		next, err := l.instance()
		if err != nil {
			l.mu.Unlock()
			return nil, err
		}
		l.next = next
	}
	l.mu.Unlock()

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()
	// The kernel completes the connect into ov after the call returns, so ov
	// is pinned on the heap until then.
	ov := &windows.Overlapped{HEvent: ev}
	var pin runtime.Pinner
	pin.Pin(ov)
	defer pin.Unpin()
	err = windows.ConnectNamedPipe(h, ov)
	switch {
	case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED):
	case errors.Is(err, windows.ERROR_IO_PENDING):
		which, werr := windows.WaitForMultipleObjects([]windows.Handle{ev, l.stop}, false, windows.INFINITE)
		if werr != nil || which != windows.WAIT_OBJECT_0 {
			_ = windows.CancelIoEx(h, ov)
			var n uint32
			_ = windows.GetOverlappedResult(h, ov, &n, true)
			_ = windows.CloseHandle(h)
			if werr != nil {
				return nil, werr
			}
			return nil, errClosed
		}
		var n uint32
		if err := windows.GetOverlappedResult(h, ov, &n, false); err != nil {
			_ = windows.CloseHandle(h)
			return nil, err
		}
	default:
		_ = windows.CloseHandle(h)
		return nil, err
	}
	var now windows.Filetime
	windows.GetSystemTimePreciseAsFileTime(&now)
	c, err := newConn(h, l.name)
	if err != nil {
		return nil, err
	}
	c.accepted = uint64(now.HighDateTime)<<32 | uint64(now.LowDateTime)
	return c, nil
}

// Close stops the listener. Connections already accepted stay open.
func (l *Listener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	_ = windows.SetEvent(l.stop)
	if l.next == 0 {
		return nil
	}
	return windows.CloseHandle(l.next)
}

// clientAccess is what a client opens a pipe with: read and write on the data
// stream, the attributes the pipe calls read and set, and SYNCHRONIZE and
// READ_CONTROL. GENERIC_READ|GENERIC_WRITE would also ask for the extended
// attributes and FILE_APPEND_DATA, which on a pipe is the right to create an
// instance: a pipe that grants clients only these rights refuses that open.
const clientAccess = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_ATTRIBUTES |
	windows.SYNCHRONIZE | windows.READ_CONTROL

// Dial connects to the pipe at name, waiting up to timeout for a free instance.
// The connection allows the server to identify the client but not to
// impersonate it.
func Dial(name string, timeout time.Duration) (*Conn, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		h, err := windows.CreateFile(p, clientAccess, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			return newConn(h, name)
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			return nil, err
		}
		wait := max(time.Until(deadline).Milliseconds(), 1)
		_, _, _ = procWaitNamedPipe.Call(uintptr(unsafe.Pointer(p)), uintptr(min(wait, 250)))
	}
}

// Exists reports whether a pipe of that name has been created.
func Exists(name string) bool {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	r, _, e := procWaitNamedPipe.Call(uintptr(unsafe.Pointer(p)), 1)
	return r != 0 || errors.Is(e, windows.ERROR_SEM_TIMEOUT)
}
