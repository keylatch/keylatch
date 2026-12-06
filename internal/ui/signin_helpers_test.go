package ui_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/ui/session"
)

// signedIn is a UI session as a page holds it: the HttpOnly cookie and the proof from sessionStorage.
type signedIn struct {
	cookie *http.Cookie
	proof  string
}

// attach makes r a request from the signed-in page.
func (s signedIn) attach(r *http.Request) {
	r.AddCookie(s.cookie)
	r.Header.Set(session.ProofHeader, s.proof)
}

var proofMeta = regexp.MustCompile(`<meta name="keylatch-proof" content="([0-9a-f]+)">`)

// proofFrom reads the proof from a bootstrap response: the JSON body of the
// desktop exchange, or the page the browser exchange returns.
func proofFrom(t testing.TB, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		var body struct {
			Proof string `json:"proof"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		return body.Proof
	}
	m := proofMeta.FindStringSubmatch(rec.Body.String())
	require.NotNil(t, m, "the bootstrap page must carry the proof: %s", rec.Body.String())
	return m[1]
}

// signInFrom reads the session a successful bootstrap response hands over.
func signInFrom(t testing.TB, rec *httptest.ResponseRecorder) signedIn {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	c := findCookie(rec, "kl_session")
	require.NotNil(t, c)
	proof := proofFrom(t, rec)
	require.Len(t, proof, 64)
	return signedIn{cookie: c, proof: proof}
}
