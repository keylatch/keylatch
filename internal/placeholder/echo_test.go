package placeholder

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/redactor"
)

// echoSecret has characters that change under JSON and percent escaping.
const echoSecret = `tok"en\with/special<chars>&0123456789abcdefghijklmnop`

// b64Stream encodes secret at byte offset k of a larger stream and returns the
// stream plus the part of it that does not depend on the neighbouring bytes.
func b64Stream(enc *base64.Encoding, secret string, k int) (stream, core string) {
	stream = enc.EncodeToString([]byte(strings.Repeat("A", k) + secret + "ZZZ"))
	return stream, stream[(8*k+5)/6 : 8*(k+len(secret))/6]
}

// echoForms returns, per encoding, what an upstream may print (emit) and the
// secret-derived text that must not survive (probe).
func echoForms(t *testing.T) (emit, probe map[string]string) {
	t.Helper()
	jsonForm, err := json.Marshal(echoSecret)
	require.NoError(t, err)
	forms := map[string]string{
		"hex":          hex.EncodeToString([]byte(echoSecret)),
		"hex upper":    strings.ToUpper(hex.EncodeToString([]byte(echoSecret))),
		"query escape": url.QueryEscape(echoSecret),
		"path escape":  url.PathEscape(echoSecret),
		"json":         string(jsonForm[1 : len(jsonForm)-1]),
	}
	var all strings.Builder
	for _, b := range []byte(echoSecret) {
		all.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{b})))
	}
	forms["percent upper"] = all.String()
	forms["percent lower"] = strings.ToLower(all.String())
	emit = maps.Clone(forms)
	for k := range 3 {
		for name, enc := range map[string]*base64.Encoding{"base64 std/": base64.StdEncoding, "base64 url/": base64.URLEncoding} {
			stream, core := b64Stream(enc, echoSecret, k)
			emit[name+string(rune('0'+k))], forms[name+string(rune('0'+k))] = stream, core
		}
	}
	forms["base64 of the header value"] = base64.StdEncoding.EncodeToString([]byte("Bearer " + echoSecret))
	emit["base64 of the header value"] = forms["base64 of the header value"]
	return emit, forms
}

func echoHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.res.mu.Lock()
	h.res.vals["secret_key"] = echoSecret
	h.res.mu.Unlock()
	return h
}

func TestEncodedEchoOfTheCredentialNeverReachesTheClient(t *testing.T) {
	emit, forms := echoForms(t)
	for name, f := range forms {
		require.GreaterOrEqual(t, len(f), 16, name)
	}
	var lines []string
	for name, f := range emit {
		lines = append(lines, name+"="+f)
	}
	h := echoHarness(t)
	h.up.fn = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo-Raw", r.Header.Get("Authorization"))
		w.Header().Set("X-Echo-B64", forms["base64 of the header value"])
		w.Header().Set("X-Echo-Query", forms["query escape"])
		w.Header().Set("Location", "/cb?token="+forms["query escape"])
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("start " + echoSecret + "\n" + strings.Join(lines, "\n") + "\nend"))
	}
	resp, body := h.do(h.client(false), "GET", "https://api.stripe.com/x", nil, map[string]string{"Authorization": "Bearer " + h.placeholder()})
	require.Equal(t, http.StatusFound, resp.StatusCode)

	assert.NotContains(t, body, echoSecret)
	for name, f := range forms {
		assert.NotContains(t, body, f, name)
		for hname, vals := range resp.Header {
			for _, v := range vals {
				assert.NotContains(t, v, f, "header %s: %s", hname, name)
			}
		}
	}
	assert.Contains(t, body, "start "+h.placeholder(), "the raw value still becomes the placeholder")
	assert.Contains(t, body, redactor.Marker)
	assert.Contains(t, resp.Header.Get("X-Echo-Raw"), h.placeholder())
	assert.Contains(t, resp.Header.Get("Location"), redactor.Marker)
}

func TestEncodedEchoSplitAcrossWritesIsMasked(t *testing.T) {
	emit, forms := echoForms(t)
	for _, name := range []string{"base64 std/1", "base64 url/2", "hex", "percent lower", "json"} {
		f, probe := emit[name], forms[name]
		for _, cut := range []int{1, len(f) / 2, len(f) - 1} {
			h := echoHarness(t)
			h.up.fn = func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("pre " + f[:cut]))
				w.(http.Flusher).Flush()
				_, _ = w.Write([]byte(f[cut:] + " post"))
			}
			_, body := h.do(h.client(false), "GET", "https://api.stripe.com/x", nil, map[string]string{"Authorization": "Bearer " + h.placeholder()})
			assert.NotContains(t, body, probe, "%s cut at %d", name, cut)
			assert.True(t, strings.HasPrefix(body, "pre ") && strings.HasSuffix(body, " post"), "%q", body)
		}
	}
}

func TestResponseWithoutASubstitutionIsRelayedUntouched(t *testing.T) {
	h := echoHarness(t)
	h.up.fn = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "5")
		_, _ = w.Write([]byte("hello"))
	}
	resp, body := h.do(h.client(false), "GET", "https://api.stripe.com/x", nil, nil)
	assert.Equal(t, "hello", body)
	assert.Equal(t, "5", resp.Header.Get("Content-Length"))
}

func TestKeylatchHeadersAndHopHeadersNeverReachTheUpstream(t *testing.T) {
	h := newHarness(t)
	_, _ = h.do(h.client(false), "GET", "https://api.stripe.com/x", nil, map[string]string{
		"X-Keylatch-Test":     "1",
		"x-keylatch-Session":  "internal",
		"X-KEYLATCH-Actor":    "someone",
		"Proxy-Authorization": "Basic Zm9vOmJhcg==",
		"Proxy-Connection":    "keep-alive",
		"X-Keylatchish":       "kept",
		"X-Other":             "kept",
	})
	reqs := h.up.requests()
	require.Len(t, reqs, 1)
	for name := range reqs[0].Header {
		assert.False(t, strings.HasPrefix(strings.ToLower(name), "x-keylatch-"), "forwarded %s", name)
	}
	assert.Empty(t, reqs[0].Header.Get("Proxy-Authorization"))
	assert.Empty(t, reqs[0].Header.Get("Proxy-Connection"))
	assert.Equal(t, "kept", reqs[0].Header.Get("X-Other"))
	assert.Equal(t, "kept", reqs[0].Header.Get("X-Keylatchish"), "only the X-Keylatch- prefix is reserved")
}

func TestEchoMaskingKeepsLargeBodiesIntact(t *testing.T) {
	h := echoHarness(t)
	filler := strings.Repeat("abcdefghij", 20000)
	h.up.fn = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(filler + base64.StdEncoding.EncodeToString([]byte(echoSecret)) + filler))
	}
	_, body := h.do(h.client(false), "GET", "https://api.stripe.com/x", nil, map[string]string{"Authorization": "Bearer " + h.placeholder()})
	assert.True(t, bytes.HasPrefix([]byte(body), []byte(filler)))
	assert.True(t, bytes.HasSuffix([]byte(body), []byte(filler)))
	assert.Equal(t, 2*len(filler)+len(redactor.Marker), len(body))
}

func TestMaskedStreamIsDeliveredAsItArrives(t *testing.T) {
	h := echoHarness(t)
	release := make(chan struct{})
	h.up.fn = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: one\n\n"))
		w.(http.Flusher).Flush()
		<-release
		_, _ = w.Write([]byte("data: " + base64.StdEncoding.EncodeToString([]byte(echoSecret)) + "\n\n"))
	}
	req, err := http.NewRequest("GET", "https://api.stripe.com/events", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+h.placeholder())
	resp, err := h.client(false).Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	first := make([]byte, len("data: one\n\n"))
	_, err = io.ReadFull(resp.Body, first)
	require.NoError(t, err, "the first event arrives while the stream is still open")
	assert.Equal(t, "data: one\n\n", string(first))

	close(release)
	rest, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "data: "+redactor.Marker+"\n\n", string(rest))
}

func TestSwapReaderHoldsBackOnlyAPossibleValuePrefix(t *testing.T) {
	swaps := []swap{{old: []byte("SECRETVALUE"), new: []byte("P")}}
	pr, pw := io.Pipe()
	r := newSwapReader(pr, swaps)
	go func() {
		_, _ = pw.Write([]byte("plain text SECR"))
		_, _ = pw.Write([]byte("ETVALUE tail"))
		_ = pw.Close()
	}()
	buf := make([]byte, 64)
	n, err := r.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "plain text ", string(buf[:n]), "only the possible start of the value waits")
	rest, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, "P tail", string(rest))
}
