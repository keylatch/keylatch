package proxy

import (
	"io"
	"net/http"
	"strings"

	"github.com/keylatch/keylatch/internal/masking"
	"github.com/keylatch/keylatch/internal/redactor"
)

// maxStrictBody is the largest response a strict route buffers to redact
// secret-shaped JSON fields. A larger one is refused rather than passed on
// unredacted.
const maxStrictBody = 8 << 20

// withheldBodyHeaders are the only response headers a route that withholds
// the body (block_body, metadata_only) passes on.
var withheldBodyHeaders = map[string]bool{
	"content-type": true, "date": true, "retry-after": true, "x-request-id": true,
}

// connectionListed returns the lower-cased names a Connection header lists;
// they are hop-by-hop for this message and never forwarded.
func connectionListed(h http.Header) map[string]bool {
	out := map[string]bool{}
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
				out[name] = true
			}
		}
	}
	return out
}

// echoMatcher matches the credential the proxy injected, in every form the
// upstream could echo it: the raw value, the header value it was sent as and
// their base64, URL, hex and JSON encodings (see internal/redactor).
func echoMatcher(values ...string) *redactor.Matcher {
	var secrets [][]byte
	for _, v := range values {
		if v != "" {
			secrets = append(secrets, []byte(v))
		}
	}
	return redactor.NewMatcher(secrets...)
}

// writeUpstreamResponse copies resp to w with the injected credential masked
// in every header (a redirect Location included) and in the body, and with
// the route's masking level applied. The caller never sees the credential,
// even when an upstream reflects the request back.
func writeUpstreamResponse(w http.ResponseWriter, resp *http.Response, level MaskingLevel, m *redactor.Matcher) {
	listed := connectionListed(resp.Header)
	keep := func(name string) bool {
		lower := strings.ToLower(name)
		if hopHeaders[lower] || listed[lower] || lower == "content-length" {
			return false
		}
		if level == MaskingLevelMetadataOnly || level == MaskingLevelBlockBody {
			return withheldBodyHeaders[lower]
		}
		return true
	}
	for k, vv := range resp.Header {
		if !keep(k) {
			continue
		}
		for _, v := range vv {
			if !m.Empty() {
				v = string(m.Redact([]byte(v)))
			}
			w.Header().Add(k, v)
		}
	}

	switch level {
	case MaskingLevelBlockBody, MaskingLevelMetadataOnly:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxStrictBody))
		w.Header().Set("Content-Length", "0")
		w.Header().Set("X-Keylatch-Body", "withheld")
		w.WriteHeader(resp.StatusCode)
		return
	case MaskingLevelStrict:
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxStrictBody+1))
		if err != nil || len(body) > maxStrictBody {
			w.Header().Del("Content-Type")
			jsonError(w, http.StatusBadGateway, "response_too_large")
			return
		}
		body = masking.RedactSecretFields(body, redactor.Marker)
		if !m.Empty() {
			body = m.Redact(body)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		return
	}

	w.WriteHeader(resp.StatusCode)
	fl, _ := w.(http.Flusher)
	out := m.NewWriter(w)
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if rerr != nil {
			break
		}
	}
	_ = out.Close()
}
