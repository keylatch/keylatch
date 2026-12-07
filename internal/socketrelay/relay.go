// Package socketrelay forwards bytes between a caller's stdio and the daemon's
// control socket. It is the body of keylatch-relay, a binary meant to be
// installed root- or package-owned and listed as a harness's excluded command
// where the harness sandbox cannot reach a Unix socket.
//
// The relay holds no key material, never starts a process, never reads its
// arguments and has no flag that changes where it connects. What the caller
// sends is the daemon's to decide.
package socketrelay

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/keylatch/keylatch/internal/version"
)

// DefaultSocket is the control socket location fixed at build time with
// -ldflags "-X github.com/keylatch/keylatch/internal/socketrelay.DefaultSocket=<path>".
// Empty selects the per-user default.
var DefaultSocket string

// SocketEnv names the optional override of the socket path. The override is
// honored only when it is a socket owned by the relay's own user inside a
// directory only that user can write.
const SocketEnv = "KEYLATCH_SOCKET"

// Lookup resolves an environment variable name to its value.
type Lookup func(string) string

// SocketPath returns the path the relay connects to.
func SocketPath(env Lookup) string {
	if v := env(SocketEnv); v != "" {
		return v
	}
	if DefaultSocket != "" {
		return DefaultSocket
	}
	if xdg := env("XDG_RUNTIME_DIR"); xdg != "" {
		return filepath.Join(xdg, "keylatch", "keylatchd.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("keylatch-%d", os.Getuid()), "keylatchd.sock")
}

// Run connects to the daemon and copies in to it and its replies to out until
// the daemon closes the connection. Arguments never reach this function.
func Run(env Lookup, in io.Reader, out io.Writer) error {
	uid := uint32(os.Getuid()) //nolint:gosec // G115: uid is non-negative
	path := SocketPath(env)
	if err := checkOwned(path, uid); err != nil {
		return err
	}
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return fmt.Errorf("no daemon on the control socket: %w", err)
	}
	defer func() { _ = conn.Close() }()
	uc := conn.(*net.UnixConn)
	peer, err := peerUID(uc)
	if err != nil || peer != uid {
		return errors.New("control socket: the listener is not this user's daemon")
	}

	go func() {
		_ = forward(uc, in)
		_ = uc.CloseWrite()
	}()
	_, err = io.Copy(out, uc)
	return err
}

// protocolVersion is the control protocol revision this relay speaks. It is
// the daemon's and the CLI's, kept here so the relay links nothing beyond the
// version package; a test holds the two equal.
const protocolVersion = 1

// maxRequestLine bounds the first frame the relay reads to stamp; it matches
// the daemon's own frame limit.
const maxRequestLine = 1 << 20

// forward copies in to w. The first line is the request: when it carries no
// protocol version the relay adds its own, since the relay is installed with
// keylatch and its callers write requests by hand. Everything after the first
// line, and a first line that is not a JSON object or already says which
// version it speaks, is copied unchanged.
func forward(w io.Writer, in io.Reader) error {
	r := bufio.NewReaderSize(in, 64<<10)
	var first []byte
	for {
		chunk, err := r.ReadSlice('\n')
		first = append(first, chunk...)
		if err == bufio.ErrBufferFull && len(first) <= maxRequestLine {
			continue
		}
		if err != nil && err != bufio.ErrBufferFull && err != io.EOF {
			return err
		}
		break
	}
	if _, err := w.Write(stampRequest(first)); err != nil {
		return err
	}
	_, err := io.Copy(w, r)
	return err
}

// stampRequest adds proto and client_version to a request line that has
// neither. Anything it cannot read as one JSON object goes out as it came.
func stampRequest(line []byte) []byte {
	body, nl := line, []byte(nil)
	if n := len(body); n > 0 && body[n-1] == '\n' {
		body, nl = body[:n-1], []byte{'\n'}
	}
	if len(body) == 0 || len(line) > maxRequestLine {
		return line
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || fields == nil {
		return line
	}
	if _, ok := fields["proto"]; ok {
		return line
	}
	if _, ok := fields["client_version"]; ok {
		return line
	}
	fields["proto"] = json.RawMessage(fmt.Sprint(protocolVersion))
	v, err := json.Marshal(version.Version)
	if err != nil {
		return line
	}
	fields["client_version"] = v
	out, err := json.Marshal(fields)
	if err != nil {
		return line
	}
	return append(out, nl...)
}
