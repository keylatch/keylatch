package gateway

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/gateway/redact"
	"github.com/keylatch/keylatch/internal/gateway/route"
	"github.com/keylatch/keylatch/internal/redactor"
)

const (
	// DefaultStreamIdleTimeout is how long a streamed response may go without
	// an upstream byte before the gateway ends it.
	DefaultStreamIdleTimeout = 60 * time.Second
	// DefaultStreamMaxBytes is the most a streamed response may carry, counted
	// after decoding. MaxBodyBytes does not apply to streams.
	DefaultStreamMaxBytes int64 = 256 << 20
	// DefaultStreamMaxDuration is the longest a streamed response may stay
	// open.
	DefaultStreamMaxDuration = 30 * time.Minute

	streamReadChunk    = 32 << 10
	streamWriteTimeout = 30 * time.Second
)

var (
	errFrameTooLarge  = errors.New("stream frame exceeds the size limit")
	errStreamTooLarge = errors.New("stream exceeds the total size limit")
)

// clientWriteError marks a failure to write to the caller, as opposed to a
// failure to read from the upstream.
type clientWriteError struct{ err error }

func (e *clientWriteError) Error() string { return "write to client: " + e.err.Error() }
func (e *clientWriteError) Unwrap() error { return e.err }

type streamKind int

const (
	streamNone streamKind = iota
	// streamSSE frames end at a blank line.
	streamSSE
	// streamLines frames end at a newline: newline-delimited JSON and chunked
	// JSON.
	streamLines
)

// streamKindOf decides whether the upstream response is relayed as it
// arrives. Only formats that are made of independent frames stream: SSE, and
// newline-delimited JSON (ndjson, jsonl). Plain application/json never does,
// whatever its length or transfer encoding: one document redacted line by line
// would lose nested secret objects, name and value pairs and multi-line key
// blocks, and would trade the MaxBodyBytes limit for the stream cap.
//
// Routes whose masking profile is metadata_only replace the whole body with a
// fixed object, which needs the body complete, so they stay buffered.
//
// A route that labels untrusted content keeps JSON streams buffered: the label
// for a JSON body is a leading /* */ comment, which is not valid inside a
// stream of JSON values, so a streaming client would fail to parse the first
// line. SSE has a comment syntax of its own, so SSE streams carry the label as
// a leading SSE comment.
func streamKindOf(resp *http.Response, rt *route.Route) streamKind {
	if redact.MaskingProfile(rt.MaskingProfile) == redact.ProfileMetadataOnly {
		return streamNone
	}
	switch streamMediaType(resp) {
	case "text/event-stream":
		return streamSSE
	case "application/x-ndjson", "application/jsonl":
		if rt.UntrustedContentSource != "" {
			return streamNone
		}
		return streamLines
	}
	return streamNone
}

// streamMediaType is the media type of the upstream response, without its
// parameters, or "" when it does not parse.
func streamMediaType(resp *http.Response) string {
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return mt
}

// frameSplitter finds frame ends in a growing buffer without rescanning.
type frameSplitter struct {
	sse       bool
	i         int
	lineEmpty bool
}

func newFrameSplitter(kind streamKind) *frameSplitter {
	return &frameSplitter{sse: kind == streamSSE, lineEmpty: true}
}

// next returns the length of the first complete frame in b, or -1. b starts at
// the frame's first byte and only grows between calls until a frame is found.
func (s *frameSplitter) next(b []byte) int {
	if !s.sse {
		if j := bytes.IndexByte(b[s.i:], '\n'); j >= 0 {
			end := s.i + j + 1
			s.i = 0
			return end
		}
		s.i = len(b)
		return -1
	}
	// A blank line ends an SSE event; a line ends at CRLF, LF or a lone CR.
	for s.i < len(b) {
		c := b[s.i]
		eol := 0
		switch c {
		case '\n':
			eol = 1
		case '\r':
			if s.i+1 == len(b) {
				return -1
			}
			eol = 1
			if b[s.i+1] == '\n' {
				eol = 2
			}
		default:
			s.lineEmpty = false
			s.i++
			continue
		}
		s.i += eol
		if s.lineEmpty {
			end := s.i
			s.i, s.lineEmpty = 0, true
			return end
		}
		s.lineEmpty = true
	}
	return -1
}

// streamConfig is what relayStream needs from the route.
type streamConfig struct {
	kind     streamKind
	provider string
	profile  redact.MaskingProfile
	patterns []string
	// frameCap is the largest frame that can be redacted; a longer one ends
	// the stream because it cannot be held and checked safely.
	frameCap int64
	// maxBytes is the total decoded size of the stream.
	maxBytes int64
	// untrustedSource, when set, is announced by a leading SSE comment.
	untrustedSource string
}

// relayStream reads src to its end and writes it to dst redacted, flushing
// after every frame.
//
// Redaction has two layers. Per frame, as in the buffered path, the injected
// credential in m is masked first, then the route's redaction runs (provider
// patterns, route patterns, masking profile): for SSE on each event's data
// payload (several data: lines are joined per the SSE spec and the payload is
// redacted as JSON when it is JSON), for JSON lines on the line. Route regexes
// and field masking therefore see one frame at a time. Across frames, a
// writer then withholds only the trailing bytes that could still grow into an
// encoding of the credential, so the credential is matched across frame and
// read boundaries. The withheld tail is released when src ends cleanly and
// dropped on any error.
func relayStream(src io.Reader, dst io.Writer, flush func() error, m *redactor.Matcher, cfg streamConfig) error {
	out := m.NewFlushWriter(dst, flush)
	write := func(p []byte) error {
		if _, err := out.Write(p); err != nil {
			return &clientWriteError{err}
		}
		return nil
	}
	if cfg.kind == streamSSE && cfg.untrustedSource != "" {
		if err := write([]byte(": keylatch:untrusted-source:" + sanitizeStreamSource(cfg.untrustedSource) + "\n\n")); err != nil {
			return err
		}
	}

	patterns := redact.CompilePatterns(cfg.patterns)
	redactText := func(b []byte) []byte {
		return redact.BodyCompiled(cfg.provider, b, cfg.profile, patterns)
	}
	emit := func(frame []byte) error {
		body := bytes.TrimRight(frame, "\r\n")
		term := frame[len(body):]
		if len(body) > 0 {
			if !m.Empty() {
				body = m.Redact(body)
			}
			if cfg.kind == streamSSE {
				body = redactSSEFrame(body, redactText)
			} else {
				body = redactText(body)
			}
		}
		joined := make([]byte, 0, len(body)+len(term))
		joined = append(append(joined, body...), term...)
		return write(joined)
	}

	split := newFrameSplitter(cfg.kind)
	tmp := make([]byte, streamReadChunk)
	var buf []byte
	var total int64
	for {
		n, rerr := src.Read(tmp)
		if n > 0 {
			total += int64(n)
			if total > cfg.maxBytes {
				return errStreamTooLarge
			}
			buf = append(buf, tmp[:n]...)
			off := 0
			for {
				end := split.next(buf[off:])
				if end < 0 {
					break
				}
				if int64(end) > cfg.frameCap {
					return errFrameTooLarge
				}
				if err := emit(buf[off : off+end]); err != nil {
					return err
				}
				off += end
			}
			if off > 0 {
				buf = append(buf[:0], buf[off:]...)
			}
			if int64(len(buf)) > cfg.frameCap {
				return errFrameTooLarge
			}
		}
		if rerr == io.EOF {
			if len(buf) > 0 {
				if err := emit(buf); err != nil {
					return err
				}
			}
			if err := out.Close(); err != nil {
				return &clientWriteError{err}
			}
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

// redactSSEFrame redacts one SSE event, without its trailing blank line. The
// data: lines are joined with newlines into the event's payload, which is
// redacted as a unit and written back as data: lines at the position of the
// first one; every other line (event, id, retry, comments) is redacted on its
// own and keeps its place and line ending.
func redactSSEFrame(frame []byte, redactText func([]byte) []byte) []byte {
	eol := "\n"
	switch {
	case bytes.Contains(frame, []byte("\r\n")):
		eol = "\r\n"
	case bytes.IndexByte(frame, '\r') >= 0 && bytes.IndexByte(frame, '\n') < 0:
		eol = "\r"
	}
	var lines [][]byte
	var data [][]byte
	dataAt := -1
	for _, line := range splitSSELines(frame) {
		if v, ok := sseDataValue(line); ok {
			if dataAt < 0 {
				dataAt = len(lines)
				lines = append(lines, nil)
			}
			data = append(data, v)
			continue
		}
		if len(line) > 0 {
			line = redactText(line)
		}
		lines = append(lines, line)
	}
	if dataAt >= 0 {
		payload := redactText(bytes.Join(data, []byte("\n")))
		var block [][]byte
		for _, part := range bytes.Split(payload, []byte("\n")) {
			if len(part) == 0 {
				block = append(block, []byte("data:"))
				continue
			}
			block = append(block, append([]byte("data: "), part...))
		}
		lines[dataAt] = bytes.Join(block, []byte(eol))
	}
	return bytes.Join(lines, []byte(eol))
}

// splitSSELines splits b at CRLF, LF and lone CR.
func splitSSELines(b []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\n':
			lines = append(lines, b[start:i])
			start = i + 1
		case '\r':
			lines = append(lines, b[start:i])
			if i+1 < len(b) && b[i+1] == '\n' {
				i++
			}
			start = i + 1
		}
	}
	return append(lines, b[start:])
}

// sseDataValue returns the value of a data field line: what follows the colon,
// less one leading space.
func sseDataValue(line []byte) ([]byte, bool) {
	if string(line) == "data" {
		return nil, true
	}
	v, ok := bytes.CutPrefix(line, []byte("data:"))
	if !ok {
		return nil, false
	}
	return bytes.TrimPrefix(v, []byte(" ")), true
}

// sanitizeStreamSource keeps the characters a source label may carry.
func sanitizeStreamSource(source string) string {
	var sb strings.Builder
	for _, r := range source {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// idleReader pushes the idle deadline back whenever the upstream delivers
// bytes.
type idleReader struct {
	r     io.Reader
	timer *time.Timer
	idle  time.Duration
}

func (i *idleReader) Read(p []byte) (int, error) {
	n, err := i.r.Read(p)
	if n > 0 {
		i.timer.Reset(i.idle)
	}
	return n, err
}

// decodeStream wraps r in the decoder for the response's Content-Encoding,
// the same encodings readUpstreamBody accepts; any other is refused here, before
// anything is written. The decoder is set up on the first Read, so the caller
// can send response headers before the upstream's first body byte arrives. A
// body with no bytes is an empty stream, not a decode error.
func decodeStream(encoding string, r io.Reader) (io.ReadCloser, error) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	switch enc {
	case "", "identity":
		return io.NopCloser(r), nil
	case "gzip", "x-gzip", "deflate":
		return &lazyDecoder{src: r, enc: enc}, nil
	}
	return nil, fmt.Errorf("%w: %q", errUnsupportedEncoding, enc)
}

type lazyDecoder struct {
	src     io.Reader
	enc     string
	r       io.Reader
	closeFn func()
	err     error
	started bool
}

func (l *lazyDecoder) start() {
	l.started = true
	br := bufio.NewReader(l.src)
	if _, err := br.Peek(1); err != nil {
		l.err = err
		return
	}
	switch l.enc {
	case "deflate":
		// HTTP deflate is zlib-wrapped, but some servers send raw DEFLATE: a
		// header that is not a valid zlib header falls back to raw.
		head, _ := br.Peek(2)
		if len(head) == 2 && head[0]&0x0f == 8 && (int(head[0])<<8|int(head[1]))%31 == 0 {
			zr, err := zlib.NewReader(br)
			if err != nil {
				l.err = fmt.Errorf("decode %s response: %w", l.enc, err)
				return
			}
			l.r, l.closeFn = zr, func() { _ = zr.Close() }
			return
		}
		fr := flate.NewReader(br)
		l.r, l.closeFn = fr, func() { _ = fr.Close() }
	default:
		gz, err := gzip.NewReader(br)
		if err != nil {
			l.err = fmt.Errorf("decode %s response: %w", l.enc, err)
			return
		}
		l.r, l.closeFn = gz, func() { _ = gz.Close() }
	}
}

func (l *lazyDecoder) Read(p []byte) (int, error) {
	if !l.started {
		l.start()
	}
	if l.err != nil {
		return 0, l.err
	}
	return l.r.Read(p)
}

func (l *lazyDecoder) Close() error {
	if l.closeFn != nil {
		l.closeFn()
	}
	return nil
}

// streamLimit values for one server.
type streamLimits struct {
	idle     time.Duration
	maxBytes int64
	maxTime  time.Duration
}

func (s *Server) streamLimits() streamLimits {
	l := streamLimits{s.opts.StreamIdleTimeout, s.opts.StreamMaxBytes, s.opts.StreamMaxDuration}
	if l.idle <= 0 {
		l.idle = DefaultStreamIdleTimeout
	}
	if l.maxBytes <= 0 {
		l.maxBytes = DefaultStreamMaxBytes
	}
	if l.maxTime <= 0 {
		l.maxTime = DefaultStreamMaxDuration
	}
	return l
}

// clientWriter writes to the caller under a fresh write deadline for every
// write and flush, and keeps the idle timer stopped while it is blocked
// writing: the idle limit is about the upstream, not a slow caller.
type clientWriter struct {
	w     http.ResponseWriter
	rc    *http.ResponseController
	timer *time.Timer
	idle  time.Duration
	sent  int64
}

func (c *clientWriter) guard(fn func() error) error {
	c.timer.Stop()
	defer c.timer.Reset(c.idle)
	_ = c.rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
	return fn()
}

func (c *clientWriter) Write(p []byte) (int, error) {
	var n int
	err := c.guard(func() (err error) {
		n, err = c.w.Write(p)
		return err
	})
	c.sent += int64(n)
	return n, err
}

func (c *clientWriter) flush() error {
	return c.guard(func() error {
		if err := c.rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		return nil
	})
}

// What ended a stream first.
const (
	streamRunning int32 = iota
	streamFinished
	streamIdleCut
	streamDurationCut
)

// streamEndReason names how a stream ended, for the audit event. A limit that
// fired wins over a clean end, because the upstream may have closed its
// response only because the limit cancelled it.
func streamEndReason(err error, idleHit, durationHit, clientGone bool) string {
	var cw *clientWriteError
	switch {
	case err == nil && !durationHit && !idleHit:
		return "ok"
	case errors.As(err, &cw):
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return "write_timeout"
		}
		return "client_disconnect"
	case errors.Is(err, errFrameTooLarge):
		return "frame_too_large"
	case errors.Is(err, errStreamTooLarge):
		return "stream_too_large"
	case durationHit:
		return "stream_duration"
	case idleHit:
		return "idle_timeout"
	case clientGone:
		return "client_disconnect"
	}
	return "upstream_read_error"
}

// streamResponse relays resp to w as it arrives and reports the outcome and
// whether the connection must be aborted so the caller sees a truncated
// stream as an error. It writes one audit event when the stream ends.
// cancelUpstream cancels the upstream request; clientCtx is the caller's
// request context.
func (s *Server) streamResponse(w http.ResponseWriter, clientCtx context.Context, cancelUpstream context.CancelFunc,
	resp *http.Response, rt *route.Route, scrub *credentialScrubber, headers http.Header, kind streamKind,
	start time.Time,
) (audit.Outcome, bool) {
	lim := s.streamLimits()
	// end records what ended the stream first. A limit that fires cancels the
	// upstream, and an upstream can answer that by closing its response
	// cleanly, so the relay's own result cannot tell a cut-short stream from a
	// finished one: whichever claims end first decides.
	var end atomic.Int32
	limit := func(why int32) func() {
		return func() {
			if end.CompareAndSwap(streamRunning, why) {
				cancelUpstream()
			}
		}
	}
	idleTimer := time.AfterFunc(lim.idle, limit(streamIdleCut))
	defer idleTimer.Stop()
	durationTimer := time.AfterFunc(lim.maxTime, limit(streamDurationCut))
	defer durationTimer.Stop()

	plain, err := decodeStream(resp.Header.Get("Content-Encoding"), &idleReader{r: resp.Body, timer: idleTimer, idle: lim.idle})
	if err != nil {
		writeError(w, http.StatusBadGateway, "upstream_encoding_unsupported", "upstream response uses a content encoding the gateway cannot redact")
		return audit.OutcomeError, false
	}
	defer func() { _ = plain.Close() }()

	headers.Del("Content-Length")
	for k, vv := range headers {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	// The stream goes out as the frame format the relay split it by, named here
	// and not copied, and a browser is told not to read it as anything else.
	switch {
	case kind == streamSSE:
		w.Header().Set("Content-Type", "text/event-stream")
	case streamMediaType(resp) == "application/jsonl":
		w.Header().Set("Content-Type", "application/jsonl")
	default:
		w.Header().Set("Content-Type", "application/x-ndjson")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(resp.StatusCode)
	cw := &clientWriter{w: w, rc: http.NewResponseController(w), timer: idleTimer, idle: lim.idle}
	_ = cw.flush()

	frameCap := rt.MaxBodyBytes
	if frameCap <= 0 {
		frameCap = DefaultMaxBody
	}
	var patterns []string
	for _, rule := range rt.Redaction {
		patterns = append(patterns, rule.Pattern)
	}
	err = relayStream(plain, cw, cw.flush, scrub.m, streamConfig{
		kind:            kind,
		provider:        rt.Provider,
		profile:         redact.MaskingProfile(rt.MaskingProfile),
		patterns:        patterns,
		frameCap:        frameCap,
		maxBytes:        lim.maxBytes,
		untrustedSource: rt.UntrustedContentSource,
	})

	end.CompareAndSwap(streamRunning, streamFinished)
	cut := end.Load()
	reason := streamEndReason(err, cut == streamIdleCut, cut == streamDurationCut, clientCtx.Err() != nil)
	outcome := audit.OutcomeOK
	if reason != "ok" && reason != "client_disconnect" {
		outcome = audit.OutcomeError
	}
	extra := s.callExtra(rt, resp.StatusCode, start, true)
	extra["bytes_sent"] = cw.sent
	extra["reason"] = reason
	// The caller may be the reason the stream ended; the event is still due.
	s.logAudit(context.WithoutCancel(clientCtx), audit.ActionGatewayCall, outcome, extra)
	return outcome, reason != "ok"
}
