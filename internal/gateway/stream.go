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
// arrives. Routes whose masking profile is metadata_only replace the whole
// body with a fixed object, which needs the body complete, so they stay
// buffered.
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
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return streamNone
	}
	switch mt {
	case "text/event-stream":
		return streamSSE
	case "application/x-ndjson", "application/jsonl", "application/json-seq":
	case "application/json":
		if resp.ContentLength >= 0 {
			return streamNone
		}
	default:
		return streamNone
	}
	if rt.UntrustedContentSource != "" {
		return streamNone
	}
	return streamLines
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

// relayStream reads src to its end and writes it to dst redacted. Each
// complete frame goes through the route's redaction (provider patterns, route
// patterns, masking profile), then through a writer that withholds only the
// bytes that could still grow into an encoding of the injected credential in
// m, and dst is flushed after every frame. The withheld tail is released when
// src ends cleanly and dropped on any error.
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

	emit := func(frame []byte) error {
		body := bytes.TrimRight(frame, "\r\n")
		term := frame[len(body):]
		red := redact.Body(cfg.provider, body, cfg.profile, cfg.patterns)
		joined := make([]byte, 0, len(red)+len(term))
		joined = append(append(joined, red...), term...)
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
			buf = append(buf[:0], buf[off:]...)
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
// the same encodings readUpstreamBody accepts. The returned func releases the
// decoder.
func decodeStream(encoding string, r io.Reader) (io.Reader, func(), error) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	switch enc {
	case "", "identity":
		return r, func() {}, nil
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, nil, fmt.Errorf("decode %s response: %w", enc, err)
		}
		return gz, func() { _ = gz.Close() }, nil
	case "deflate":
		// HTTP deflate is zlib-wrapped, but some servers send raw DEFLATE.
		br := bufio.NewReader(r)
		head, err := br.Peek(2)
		if err != nil {
			return nil, nil, fmt.Errorf("decode %s response: %w", enc, err)
		}
		if head[0]&0x0f == 8 && (int(head[0])<<8|int(head[1]))%31 == 0 {
			zr, err := zlib.NewReader(br)
			if err != nil {
				return nil, nil, fmt.Errorf("decode %s response: %w", enc, err)
			}
			return zr, func() { _ = zr.Close() }, nil
		}
		fr := flate.NewReader(br)
		return fr, func() { _ = fr.Close() }, nil
	}
	return nil, nil, fmt.Errorf("%w: %q", errUnsupportedEncoding, enc)
}

// streamLimits returns the idle timeout and total size cap for streamed
// responses.
func (s *Server) streamLimits() (time.Duration, int64) {
	idle, total := s.opts.StreamIdleTimeout, s.opts.StreamMaxBytes
	if idle <= 0 {
		idle = DefaultStreamIdleTimeout
	}
	if total <= 0 {
		total = DefaultStreamMaxBytes
	}
	return idle, total
}

// streamResponse relays resp to w as it arrives and reports the outcome and
// whether the connection must be aborted so the caller sees a truncated
// stream as an error. cancelUpstream cancels the upstream request;
// clientCtx is the caller's request context.
func (s *Server) streamResponse(w http.ResponseWriter, clientCtx context.Context, cancelUpstream context.CancelFunc,
	resp *http.Response, rt *route.Route, scrub *credentialScrubber, headers http.Header, kind streamKind,
	start time.Time,
) (audit.Outcome, bool) {
	idle, maxBytes := s.streamLimits()
	var idleHit atomic.Bool
	timer := time.AfterFunc(idle, func() {
		idleHit.Store(true)
		cancelUpstream()
	})
	defer timer.Stop()

	plain, closeDecoder, err := decodeStream(resp.Header.Get("Content-Encoding"), &idleReader{r: resp.Body, timer: timer, idle: idle})
	if err != nil {
		if errors.Is(err, errUnsupportedEncoding) {
			writeError(w, http.StatusBadGateway, "upstream_encoding_unsupported", "upstream response uses a content encoding the gateway cannot redact")
		} else {
			writeError(w, http.StatusBadGateway, "upstream_read_error", "failed to read upstream response")
		}
		return audit.OutcomeError, false
	}
	defer closeDecoder()

	s.logAudit(clientCtx, audit.ActionGatewayCall, audit.OutcomeOK, s.callExtra(rt, resp.StatusCode, start, true))

	headers.Del("Content-Length")
	for k, vv := range headers {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	flush := func() error {
		_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		return nil
	}
	_ = flush()

	frameCap := rt.MaxBodyBytes
	if frameCap <= 0 {
		frameCap = DefaultMaxBody
	}
	var patterns []string
	for _, rule := range rt.Redaction {
		patterns = append(patterns, rule.Pattern)
	}
	err = relayStream(plain, w, flush, scrub.m, streamConfig{
		kind:            kind,
		provider:        rt.Provider,
		profile:         redact.MaskingProfile(rt.MaskingProfile),
		patterns:        patterns,
		frameCap:        frameCap,
		maxBytes:        maxBytes,
		untrustedSource: rt.UntrustedContentSource,
	})
	if err == nil {
		return audit.OutcomeOK, false
	}

	var cw *clientWriteError
	reason := "upstream_read_error"
	switch {
	case errors.As(err, &cw) || clientCtx.Err() != nil:
		// The caller left; nothing to report.
		return audit.OutcomeOK, true
	case errors.Is(err, errFrameTooLarge):
		reason = "frame_too_large"
	case errors.Is(err, errStreamTooLarge):
		reason = "stream_too_large"
	case idleHit.Load():
		reason = "idle_timeout"
	}
	s.logAudit(clientCtx, audit.ActionGatewayCall, audit.OutcomeError, map[string]any{
		"provider": rt.Provider,
		"streamed": true,
		"reason":   reason,
	})
	return audit.OutcomeError, true
}
