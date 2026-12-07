//go:build darwin || linux

package contained

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/keylatch/keylatch/internal/redactor"
	"golang.org/x/sys/unix"
)

// The broker and the sandbox helper speak length-prefixed JSON frames over a
// Unix socket: four bytes of big-endian length, then one JSON object. The first
// frame is the broker's request. A start request carries startFDs descriptors
// with it as SCM_RIGHTS: the run's standard input, output and error, whatever
// the platform's egress needs and, last, the connection of the caller the run is
// for. The helper reads the caller's uid from that last descriptor itself and
// takes no uid from the request. It answers with events, the broker with
// controls, and the run lasts as long as the connection does.
const (
	// helperVersion is the protocol the broker and the helper speak.
	helperVersion = 1
	// maxStartFrame bounds a request: an environment of placeholders, honey
	// files and paths.
	maxStartFrame = 1 << 20
	// maxFrame bounds every other frame.
	maxFrame = 64 << 10
	// maxEventFrame bounds what the helper reports, which carries the scan's
	// report of what a run wrote.
	maxEventFrame = 1 << 20

	opStart = "start"
)

// helperRequest is the first frame of a connection.
type helperRequest struct {
	V    int    `json:"v"`
	Op   string `json:"op"`
	Spec *Spec  `json:"spec,omitempty"`
}

// helperEvent is what the helper reports: that the run started, how it ended,
// or why it could not.
type helperEvent struct {
	Started bool   `json:"started,omitempty"`
	Exit    *int   `json:"exit,omitempty"`
	Error   string `json:"error,omitempty"`
	// Scan is the report of the scan the request asked for, sent before the exit.
	Scan *redactor.LeadReport `json:"scan,omitempty"`
}

// helperControl is what the broker tells a running sandbox.
type helperControl struct {
	Signal int `json:"signal,omitempty"`
	// Scan is the plan of the scan of the project, sent to the launcher once the
	// run has started: until then the launcher holds nothing that a process of
	// its user could use, and it makes itself undebuggable before it reads this.
	Scan *redactor.LeadPlan `json:"scan,omitempty"`
}

var errFrameTooLarge = errors.New("contained: frame is larger than the protocol allows")

func writeFrame(w io.Writer, v any, limit int) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(body) > limit {
		return errFrameTooLarge
	}
	_, err = w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)) //nolint:gosec // G115: bounded by limit above
	return err
}

// readFrame reads one frame into v, refusing a frame over limit, an unknown
// field and anything after the object.
func readFrame(r io.Reader, v any, limit int) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	return decodeBody(r, head, v, limit)
}

func decodeBody(r io.Reader, head [4]byte, v any, limit int) error {
	body, err := readBody(r, head, limit)
	if err != nil {
		return err
	}
	return strictDecode(body, v)
}

func readBody(r io.Reader, head [4]byte, limit int) ([]byte, error) {
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || int64(n) > int64(limit) {
		return nil, errFrameTooLarge
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}

func strictDecode(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("contained: malformed frame: %w", err)
	}
	if dec.More() {
		return errors.New("contained: malformed frame: trailing data")
	}
	return nil
}

// errVersion is returned for a request of a protocol this helper does not
// speak, before the rest of it is parsed: a newer broker's request may have
// fields this one does not know.
type errVersion int

func (e errVersion) Error() string { return fmt.Sprintf("protocol version %d is not served", int(e)) }

// decodeRequest reads the version first and then the whole request strictly.
func decodeRequest(body []byte, req *helperRequest) error {
	var v struct {
		V int `json:"v"`
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&v); err != nil {
		return fmt.Errorf("contained: malformed frame: %w", err)
	}
	if v.V != helperVersion {
		return errVersion(v.V)
	}
	return strictDecode(body, req)
}

// sendStart writes the start request with its descriptors attached to the
// first bytes, so the helper receives them with the length.
func sendStart(conn *net.UnixConn, req helperRequest, fds []int) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if len(body) > maxStartFrame {
		return errFrameTooLarge
	}
	frame := append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...) //nolint:gosec // G115: bounded above
	var oob []byte
	if len(fds) > 0 {
		oob = unix.UnixRights(fds...)
	}
	n, _, err := conn.WriteMsgUnix(frame, oob, nil)
	if err != nil {
		return err
	}
	for n < len(frame) {
		m, err := conn.Write(frame[n:])
		if err != nil {
			return err
		}
		n += m
	}
	return nil
}

// readRequest reads the first frame and the descriptors that came with it. The
// caller owns the files; they are closed here when the request is refused.
func readRequest(conn *net.UnixConn) (helperRequest, []*os.File, error) {
	var req helperRequest
	var head [4]byte
	oob := make([]byte, unix.CmsgSpace(startFDs*4))
	n, oobn, _, _, err := conn.ReadMsgUnix(head[:], oob)
	files := filesOf(oob[:oobn])
	fail := func(err error) (helperRequest, []*os.File, error) {
		for _, f := range files {
			_ = f.Close()
		}
		return req, nil, err
	}
	if err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(conn, head[n:]); err != nil {
		return fail(err)
	}
	body, err := readBody(conn, head, maxStartFrame)
	if err != nil {
		return fail(err)
	}
	if err := decodeRequest(body, &req); err != nil {
		return fail(err)
	}
	return req, files, nil
}

// socketFDs returns the descriptors a control message buffer carries.
func socketFDs(oob []byte) ([]int, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("contained: parse control message: %w", err)
	}
	var out []int
	for i := range msgs {
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			continue
		}
		out = append(out, fds...)
	}
	return out, nil
}

func filesOf(oob []byte) []*os.File {
	fds, _ := socketFDs(oob)
	files := make([]*os.File, len(fds))
	for i, fd := range fds {
		files[i] = os.NewFile(uintptr(fd), "inherited")
	}
	return files
}

// launchRequest is what the helper, as root, tells the launcher it started as
// the caller: the account it switched to, which the launcher verifies it
// became, and the run's directory.
type launchRequest struct {
	Spec   Spec     `json:"spec"`
	UID    uint32   `json:"uid"`
	GID    uint32   `json:"gid"`
	Groups []uint32 `json:"groups,omitempty"`
	RunDir string   `json:"run_dir"`
	// Home is the account's home directory from the account database, which the
	// launcher derives the credential directories and the caches from.
	Home string `json:"home"`
	// ScanFollows says the project is to be scanned for what the run writes, with
	// a plan that comes after the start (see helperControl.Scan).
	ScanFollows bool `json:"scan_follows,omitempty"`
}
