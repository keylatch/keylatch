package gateway

import (
	"bytes"
	"encoding/json"
	"html"
	"net/http"
	"strings"

	"github.com/keylatch/keylatch/internal/redactor"
	"github.com/keylatch/keylatch/internal/registry"
)

// credentialScrubber masks a credential the gateway injected if the upstream
// echoes it back (an error page, a debug endpoint, a redirect Location).
type credentialScrubber struct{ m *redactor.Matcher }

func newCredentialScrubber(placement registry.AuthPlacement, cred []byte) *credentialScrubber {
	if len(cred) == 0 {
		return &credentialScrubber{}
	}
	secrets := [][]byte{cred}
	if placement.In == "basic" {
		secrets = append(secrets, []byte(placement.Name+":"+string(cred)))
	}
	// Forms the redactor does not derive itself: HTML entities and JSON with escaped slashes (\/).
	c := string(cred)
	secrets = append(secrets, []byte(html.EscapeString(c)))
	for _, escapeHTML := range []bool{true, false} {
		if j, ok := jsonEscapedSlashes(c, escapeHTML); ok {
			secrets = append(secrets, []byte(j))
		}
	}
	return &credentialScrubber{m: redactor.NewMatcher(secrets...)}
}

// jsonEscapedSlashes returns s as a JSON string body with "/" written as "\/".
func jsonEscapedSlashes(s string, escapeHTML bool) (string, bool) {
	if !strings.Contains(s, "/") {
		return "", false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		return "", false
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	return strings.ReplaceAll(out[1:len(out)-1], "/", `\/`), true
}

// bytes masks every known form of the credential in b. The gateway buffers the
// whole response before this runs, so a match cannot straddle a read boundary.
func (s *credentialScrubber) bytes(b []byte) []byte {
	if s.m.Empty() {
		return b
	}
	return s.m.Redact(b)
}

// headers masks every value of every header.
func (s *credentialScrubber) headers(h http.Header) {
	for _, vv := range h {
		for i, v := range vv {
			vv[i] = string(s.bytes([]byte(v)))
		}
	}
}
