package gateway

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/gateway/route"
	"github.com/keylatch/keylatch/internal/redactor"
	"github.com/keylatch/keylatch/internal/registry"
)

// streamTestSecret is a made-up credential with characters that encode
// differently in each form ("/", "+", "<", "&", a space).
const streamTestSecret = "kl-Tq9x/Zv+Lm3Wp7Rc2<Nb5&Hd8 Fs4Jg"

// streamSecretForms returns the injected credential in every encoding the
// gateway holds back, as the stand-in upstream might echo it.
func streamSecretForms(placement registry.AuthPlacement, secret string) map[string]string {
	raw := []byte(secret)
	forms := map[string]string{
		"raw":         secret,
		"b64-std":     base64.StdEncoding.EncodeToString(raw),
		"b64-std-raw": base64.RawStdEncoding.EncodeToString(raw),
		"b64-url":     base64.URLEncoding.EncodeToString(raw),
		"b64-url-raw": base64.RawURLEncoding.EncodeToString(raw),
		"hex-lower":   hex.EncodeToString(raw),
		"hex-upper":   strings.ToUpper(hex.EncodeToString(raw)),
		"url-query":   url.QueryEscape(secret),
		"url-path":    url.PathEscape(secret),
		"html":        html.EscapeString(secret),
	}
	j, _ := json.Marshal(secret)
	forms["json"] = strings.Trim(string(j), `"`)
	for i, esc := range []bool{true, false} {
		if v, ok := jsonEscapedSlashes(secret, esc); ok {
			forms["json-slash-"+string(rune('a'+i))] = v
		}
	}
	// A secret in the middle of a longer base64 run sits at another alignment.
	for pad := 1; pad <= 2; pad++ {
		enc := base64.StdEncoding.EncodeToString(append(bytes.Repeat([]byte{'x'}, pad), raw...))
		forms["b64-shifted-"+string(rune('0'+pad))] = enc[pad:]
	}
	if placement.In == "basic" {
		forms["basic"] = placement.Name + ":" + secret
		forms["basic-b64"] = base64.StdEncoding.EncodeToString([]byte(placement.Name + ":" + secret))
	}
	return forms
}

func streamTestConfig(kind streamKind) streamConfig {
	return streamConfig{kind: kind, provider: "teststream", frameCap: 1 << 20, maxBytes: 1 << 30}
}

var streamMatchers sync.Map

// cachedStreamMatcher builds the matcher once per credential and placement; a
// Matcher is immutable and safe to share.
func cachedStreamMatcher(placement registry.AuthPlacement, secret string) *redactor.Matcher {
	key := placement.In + "|" + placement.Name + "|" + secret
	if m, ok := streamMatchers.Load(key); ok {
		return m.(*redactor.Matcher)
	}
	m := newCredentialScrubber(placement, []byte(secret)).m
	streamMatchers.Store(key, m)
	return m
}

// relayTo runs the streaming path over src and returns what the client got.
func relayTo(t testing.TB, src io.Reader, secret string, placement registry.AuthPlacement, cfg streamConfig) string {
	t.Helper()
	var out bytes.Buffer
	m := cachedStreamMatcher(placement, secret)
	require.NoError(t, relayStream(src, &out, func() error { return nil }, m, cfg))
	return out.String()
}

func chunked(input string, cuts ...int) io.Reader {
	var parts []io.Reader
	prev := 0
	for _, c := range append(cuts, len(input)) {
		parts = append(parts, strings.NewReader(input[prev:c]))
		prev = c
	}
	return io.MultiReader(parts...)
}

// streamBody builds a stream that reflects every form of the secret, in the
// framing of kind.
func streamBody(kind streamKind, forms map[string]string, names []string) string {
	var sb strings.Builder
	for _, name := range names {
		v := forms[name]
		switch kind {
		case streamSSE:
			sb.WriteString(`data: {"delta":"before ` + v + ` after"}` + "\n\n")
			sb.WriteString("event: note\r\ndata: " + v + "\r\n\r\n")
		default:
			sb.WriteString(`{"delta":"before ` + v + ` after"}` + "\n")
		}
	}
	return sb.String()
}

func sortedNames(forms map[string]string) []string {
	names := make([]string, 0, len(forms))
	for n := range forms {
		names = append(names, n)
	}
	// Stable order keeps failures reproducible.
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	return names
}

func requireNoForm(t testing.TB, out string, forms map[string]string, where string) {
	t.Helper()
	for name, v := range forms {
		if len(v) >= 4 && strings.Contains(out, v) {
			t.Fatalf("%s: the %s form of the credential reached the client:\n%s", where, name, out)
		}
	}
}

// TestRelayStream_NoEncodingSurvivesAnySplit sends the credential in every
// encoding the gateway holds back and cuts the stream at every byte offset,
// then one byte at a time. The client never gets any form, and the output does
// not depend on where the cuts fall.
func TestRelayStream_NoEncodingSurvivesAnySplit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		kind      streamKind
		placement registry.AuthPlacement
	}{
		{"sse bearer", streamSSE, registry.AuthPlacement{In: "header", Name: "Authorization", Scheme: "Bearer"}},
		{"json lines bearer", streamLines, registry.AuthPlacement{In: "header", Name: "Authorization", Scheme: "Bearer"}},
		{"sse basic", streamSSE, registry.AuthPlacement{In: "basic", Name: "svc"}},
		{"json lines basic", streamLines, registry.AuthPlacement{In: "basic", Name: "svc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forms := streamSecretForms(tc.placement, streamTestSecret)
			cfg := streamTestConfig(tc.kind)

			all := streamBody(tc.kind, forms, sortedNames(forms))
			for name, v := range forms {
				require.Contains(t, all, v, "form %s is in the input", name)
			}
			want := relayTo(t, strings.NewReader(all), streamTestSecret, tc.placement, cfg)
			requireNoForm(t, want, forms, "whole stream")
			require.Contains(t, want, redactorMarker)
			got := relayTo(t, iotest.OneByteReader(strings.NewReader(all)), streamTestSecret, tc.placement, cfg)
			require.Equal(t, want, got, "byte at a time")

			// Every form on its own, cut at every byte offset.
			for name := range forms {
				input := streamBody(tc.kind, forms, []string{name})
				whole := relayTo(t, strings.NewReader(input), streamTestSecret, tc.placement, cfg)
				requireNoForm(t, whole, map[string]string{name: forms[name]}, name+" whole")
				for cut := 0; cut <= len(input); cut++ {
					got := relayTo(t, chunked(input, cut), streamTestSecret, tc.placement, cfg)
					if got != whole {
						t.Fatalf("form %s cut at %d changed the output:\n got %q\nwant %q", name, cut, got, whole)
					}
				}
			}
		})
	}
}

const redactorMarker = "[REDACTED]"

func FuzzRelayStreamChunking(f *testing.F) {
	placement := registry.AuthPlacement{In: "header", Name: "Authorization", Scheme: "Bearer"}
	forms := streamSecretForms(placement, streamTestSecret)
	names := sortedNames(forms)
	f.Add("lead ", " tail", []byte{1, 2, 3}, uint8(0), false)
	f.Add("", "", []byte{7}, uint8(5), true)
	f.Add("\n\n", "\r\n", []byte{1}, uint8(11), false)
	f.Add("data: ", "\n\n", []byte{2, 9, 40}, uint8(3), true)

	f.Fuzz(func(t *testing.T, prefix, suffix string, sizes []byte, pick uint8, sse bool) {
		if len(prefix) > 128 || len(suffix) > 128 {
			t.Skip()
		}
		name := names[int(pick)%len(names)]
		kind := streamLines
		if sse {
			kind = streamSSE
		}
		input := prefix + forms[name] + suffix + "\n\n"
		cfg := streamTestConfig(kind)
		want := relayTo(t, strings.NewReader(input), streamTestSecret, placement, cfg)
		requireNoForm(t, want, map[string]string{name: forms[name]}, "whole stream")

		var cuts []int
		for i, off := 0, 0; len(sizes) > 0 && off < len(input); i++ {
			off += 1 + int(sizes[i%len(sizes)])%23
			if off < len(input) {
				cuts = append(cuts, off)
			}
		}
		got := relayTo(t, chunked(input, cuts...), streamTestSecret, placement, cfg)
		if got != want {
			t.Fatalf("chunking %v changed the output\n got %q\nwant %q", cuts, got, want)
		}
	})
}

func TestFrameSplitter(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kind  streamKind
		input string
		want  []string
	}{
		{"sse lf", streamSSE, "data: a\n\ndata: b\n\n", []string{"data: a\n\n", "data: b\n\n"}},
		{"sse crlf", streamSSE, "data: a\r\n\r\ndata: b\r\n\r\n", []string{"data: a\r\n\r\n", "data: b\r\n\r\n"}},
		{"sse lone cr", streamSSE, "data: a\r\rdata: b\r\rx", []string{"data: a\r\r", "data: b\r\r"}},
		{"sse multi-line event", streamSSE, "event: x\ndata: 1\ndata: 2\n\n", []string{"event: x\ndata: 1\ndata: 2\n\n"}},
		{"sse comment", streamSSE, ": ping\n\ndata: a\n\n", []string{": ping\n\n", "data: a\n\n"}},
		{"sse open frame", streamSSE, "data: a\n\ndata: b", []string{"data: a\n\n"}},
		{"lines", streamLines, "{\"a\":1}\n{\"b\":2}\n{\"c\"", []string{"{\"a\":1}\n", "{\"b\":2}\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The same result however the bytes arrive.
			for _, step := range []int{len(tc.input), 1, 3} {
				sp := newFrameSplitter(tc.kind)
				var got []string
				var buf []byte
				for i := 0; i < len(tc.input); i += step {
					buf = append(buf, tc.input[i:min(i+step, len(tc.input))]...)
					for {
						n := sp.next(buf)
						if n < 0 {
							break
						}
						got = append(got, string(buf[:n]))
						buf = buf[n:]
					}
				}
				assert.Equal(t, tc.want, got, "step %d", step)
			}
		})
	}
}

func TestRelayStream_RedactsEachFrameWithTheRouteRules(t *testing.T) {
	cfg := streamTestConfig(streamSSE)
	cfg.patterns = []string{`ticket-[0-9]+`}
	in := "data: {\"api_key\":\"abcdefghijkl\",\"n\":1}\n\ndata: see ticket-4242 now\n\n"
	got := relayTo(t, strings.NewReader(in), "", registry.AuthPlacement{}, cfg)
	assert.NotContains(t, got, "abcdefghijkl")
	assert.NotContains(t, got, "ticket-4242")
	assert.Equal(t, 2, strings.Count(got, "\n\n"), "frame terminators are kept: %q", got)
}

func TestRelayStream_LimitsEndTheStream(t *testing.T) {
	var out bytes.Buffer
	flush := func() error { return nil }
	m := newCredentialScrubber(registry.AuthPlacement{}, nil).m

	cfg := streamTestConfig(streamSSE)
	cfg.frameCap = 32
	err := relayStream(strings.NewReader("data: ok\n\n"+"data: "+strings.Repeat("x", 100)), &out, flush, m, cfg)
	require.ErrorIs(t, err, errFrameTooLarge)
	assert.Equal(t, "data: ok\n\n", out.String(), "the frame before the oversized one is delivered")

	out.Reset()
	cfg = streamTestConfig(streamLines)
	cfg.maxBytes = 20
	err = relayStream(strings.NewReader(strings.Repeat("{\"a\":1}\n", 10)), &out, flush, m, cfg)
	require.ErrorIs(t, err, errStreamTooLarge)

	out.Reset()
	err = relayStream(io.MultiReader(strings.NewReader("data: a\n\n"), iotest.ErrReader(errors.New("reset"))), &out, flush, m, streamTestConfig(streamSSE))
	require.Error(t, err)
	assert.Equal(t, "data: a\n\n", out.String())
}

func TestRelayStream_ErrorDropsTheHeldTail(t *testing.T) {
	m := newCredentialScrubber(registry.AuthPlacement{}, []byte(streamTestSecret)).m
	var out bytes.Buffer
	src := io.MultiReader(strings.NewReader("data: "+streamTestSecret[:10]), iotest.ErrReader(errors.New("reset")))
	err := relayStream(src, &out, func() error { return nil }, m, streamTestConfig(streamSSE))
	require.Error(t, err)
	assert.NotContains(t, out.String(), streamTestSecret[:10], "a partial credential is not released when the stream breaks")
}

func TestRelayStream_UntrustedSourceLabelOnSSE(t *testing.T) {
	cfg := streamTestConfig(streamSSE)
	cfg.untrustedSource = "web page!"
	got := relayTo(t, strings.NewReader("data: a\n\n"), "", registry.AuthPlacement{}, cfg)
	assert.Equal(t, ": keylatch:untrusted-source:webpage\n\ndata: a\n\n", got)
}

func TestDecodeStream(t *testing.T) {
	plain := "data: hello\n\n"
	gz := func() []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(plain))
		_ = w.Close()
		return b.Bytes()
	}()
	zl := func() []byte {
		var b bytes.Buffer
		w := zlib.NewWriter(&b)
		_, _ = w.Write([]byte(plain))
		_ = w.Close()
		return b.Bytes()
	}()
	fl := func() []byte {
		var b bytes.Buffer
		w, _ := flate.NewWriter(&b, flate.DefaultCompression)
		_, _ = w.Write([]byte(plain))
		_ = w.Close()
		return b.Bytes()
	}()
	for _, tc := range []struct {
		enc  string
		data []byte
	}{{"", []byte(plain)}, {"identity", []byte(plain)}, {"gzip", gz}, {"x-gzip", gz}, {"deflate", zl}, {"deflate", fl}} {
		r, err := decodeStream(tc.enc, bytes.NewReader(tc.data))
		require.NoError(t, err, tc.enc)
		got, err := io.ReadAll(r)
		_ = r.Close()
		require.NoError(t, err, tc.enc)
		assert.Equal(t, plain, string(got), tc.enc)
	}
	// An empty body is an empty stream for every encoding.
	for _, enc := range []string{"gzip", "deflate"} {
		r, err := decodeStream(enc, strings.NewReader(""))
		require.NoError(t, err)
		got, err := io.ReadAll(r)
		require.NoError(t, err, enc)
		assert.Empty(t, got)
	}
	_, err := decodeStream("br", strings.NewReader(plain))
	require.ErrorIs(t, err, errUnsupportedEncoding)
	// A corrupt body is reported when it is read, after headers are out.
	r, err := decodeStream("gzip", strings.NewReader("not gzip at all"))
	require.NoError(t, err)
	_, err = io.ReadAll(r)
	require.Error(t, err)
}

func TestStreamKindOf(t *testing.T) {
	for _, tc := range []struct {
		ctype     string
		length    int64
		profile   string
		untrusted string
		want      streamKind
	}{
		{"text/event-stream", -1, "", "", streamSSE},
		{"text/event-stream; charset=utf-8", 10, "basic", "", streamSSE},
		{"application/x-ndjson", -1, "", "", streamLines},
		{"application/jsonl", 5, "", "", streamLines},
		{"application/json-seq", -1, "", "", streamNone},
		{"application/json", -1, "", "", streamNone},
		{"application/json", 0, "", "", streamNone},
		{"application/json", 42, "", "", streamNone},
		{"text/html", -1, "", "", streamNone},
		{"", -1, "", "", streamNone},
		{"text/event-stream", -1, "metadata_only", "", streamNone},
		{"application/json", -1, "metadata_only", "", streamNone},
		{"text/event-stream", -1, "", "web", streamSSE},
		{"application/x-ndjson", -1, "", "web", streamNone},
	} {
		resp := &http.Response{Header: http.Header{"Content-Type": {tc.ctype}}, ContentLength: tc.length}
		rt := &route.Route{MaskingProfile: tc.profile, UntrustedContentSource: tc.untrusted}
		assert.Equal(t, tc.want, streamKindOf(resp, rt), "%+v", tc)
	}
}

// ---- end to end through the gateway handler ----

func streamGateway(t *testing.T, h http.HandlerFunc) (*sdkGateway, *sdkUpstream, string) {
	t.Helper()
	up := newSDKUpstream(t)
	up.custom = h
	g := newSDKGateway(t, up)
	return g, up, g.session(t, "openai")
}

func streamRequest(t *testing.T, g *sdkGateway, jwtStr string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, g.url+"/sdk/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+jwtStr)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	return client.Do(req)
}

func streamEvents(t *testing.T, g *sdkGateway, outcome audit.Outcome) []audit.Event {
	t.Helper()
	var got []audit.Event
	for _, ev := range g.h.events(t) {
		if ev.Action == audit.ActionGatewayCall && ev.Outcome == outcome {
			got = append(got, ev)
		}
	}
	return got
}

func TestStreamHandler_FirstFrameArrivesBeforeTheUpstreamFinishes(t *testing.T) {
	release := make(chan struct{})
	g, up, jwtStr := streamGateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: last\n\n")
	})
	_ = up
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))
	assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	assert.EqualValues(t, -1, resp.ContentLength)

	buf := make([]byte, len("data: first\n\n"))
	_, err = io.ReadFull(resp.Body, buf)
	require.NoError(t, err)
	assert.Equal(t, "data: first\n\n", string(buf))

	close(release)
	rest, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "data: last\n\n", string(rest))

	require.Eventually(t, func() bool { return len(streamEvents(t, g, audit.OutcomeOK)) == 1 }, 5*time.Second, 10*time.Millisecond)
	ev := streamEvents(t, g, audit.OutcomeOK)[0]
	assert.Equal(t, true, ev.Extra["streamed"])
	assert.Equal(t, "ok", ev.Extra["reason"])
	assert.EqualValues(t, len("data: first\n\ndata: last\n\n"), ev.Extra["bytes_sent"])
	assert.Positive(t, ev.Extra["duration_ms"])
}

func TestStreamHandler_EchoedCredentialNeverReachesTheClient(t *testing.T) {
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		// The credential straddles two flushed writes.
		_, _ = io.WriteString(w, "data: key="+key[:12])
		fl.Flush()
		time.Sleep(20 * time.Millisecond)
		_, _ = io.WriteString(w, key[12:]+"\n\ndata: b64="+base64.StdEncoding.EncodeToString([]byte(key))+"\n\n")
	})
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.NotContains(t, string(body), sdkOpenAIKey)
	assert.NotContains(t, string(body), base64.StdEncoding.EncodeToString([]byte(sdkOpenAIKey)))
	assert.Equal(t, 2, strings.Count(string(body), redactorMarker), string(body))
}

func TestStreamHandler_DecodesGzipOnTheFly(t *testing.T) {
	release := make(chan struct{})
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, "data: one\n\n")
		_ = zw.Flush()
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(zw, "data: two\n\n")
		_ = zw.Close()
	})
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Empty(t, resp.Header.Get("Content-Encoding"))
	buf := make([]byte, len("data: one\n\n"))
	_, err = io.ReadFull(resp.Body, buf)
	require.NoError(t, err)
	assert.Equal(t, "data: one\n\n", string(buf))
	close(release)
	rest, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "data: two\n\n", string(rest))
}

func TestStreamHandler_RefusesUnsupportedEncodingBeforeAnyHeader(t *testing.T) {
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(w, "data: x\n\n")
	})
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
	assert.Contains(t, string(body), "upstream_encoding_unsupported")
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
}

// A stream goes out as the frame format the relay split it by, with no
// parameter or second type from upstream, and browsers are told not to sniff.
func TestStreamHandler_NamesTheStreamTypeItself(t *testing.T) {
	for _, tc := range []struct{ upstream, want string }{
		{"text/event-stream; charset=utf-8", "text/event-stream"},
		{"application/x-ndjson; profile=x", "application/x-ndjson"},
		{"application/jsonl", "application/jsonl"},
	} {
		g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", tc.upstream)
			_, _ = io.WriteString(w, "{}\n\n")
		})
		resp, err := streamRequest(t, g, jwtStr)
		require.NoError(t, err)
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, []string{tc.want}, resp.Header.Values("Content-Type"), tc.upstream)
		assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"), tc.upstream)
	}
}

func TestStreamHandler_NDJSONIsRelayedLineByLine(t *testing.T) {
	release := make(chan struct{})
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, `{"n":1,"api_key":"abcdefghijkl"}`+"\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, `{"n":2}`+"\n")
	})
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	defer resp.Body.Close()
	line, err := bufioLine(resp.Body)
	require.NoError(t, err)
	assert.NotContains(t, line, "abcdefghijkl")
	assert.Contains(t, line, `"n":1`)
	close(release)
	rest, _ := io.ReadAll(resp.Body)
	assert.Equal(t, `{"n":2}`+"\n", string(rest))
}

func bufioLine(r io.Reader) (string, error) {
	var sb strings.Builder
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(r, one); err != nil {
			return sb.String(), err
		}
		sb.Write(one)
		if one[0] == '\n' {
			return sb.String(), nil
		}
	}
}

func TestStreamHandler_SmallJSONStaysBuffered(t *testing.T) {
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, `{"ok":true}`, string(body))
	for _, ev := range streamEvents(t, g, audit.OutcomeOK) {
		assert.NotContains(t, ev.Extra, "streamed")
	}
}

func TestStreamHandler_MetadataOnlyRouteStaysBuffered(t *testing.T) {
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: secret text\n\n")
	})
	rt, ok := g.h.srv.router.Match(http.MethodPost, "/sdk/openai/v1/chat/completions")
	require.True(t, ok)
	rt.MaskingProfile = "metadata_only"
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, `{}`, string(body))
}

func TestStreamHandler_UntrustedSourceLabels(t *testing.T) {
	for _, tc := range []struct {
		name, ctype, body, want string
	}{
		{"sse", "text/event-stream", "data: a\n\n", ": keylatch:untrusted-source:web\n\ndata: a\n\n"},
		{"ndjson stays buffered with the comment prefix", "application/x-ndjson", `{"a":1}` + "\n", "/* keylatch:untrusted-source:web */\n" + `{"a":1}` + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.ctype)
				_, _ = io.WriteString(w, tc.body)
			})
			rt, ok := g.h.srv.router.Match(http.MethodPost, "/sdk/openai/v1/chat/completions")
			require.True(t, ok)
			rt.UntrustedContentSource = "web"
			resp, err := streamRequest(t, g, jwtStr)
			require.NoError(t, err)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			assert.Equal(t, tc.want, string(body))
		})
	}
}

// requireAbortedStream reads resp until it breaks: a stream the gateway cut
// short must look like an error to the client, never like a complete answer.
func requireAbortedStream(t *testing.T, resp *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.Error(t, err, "the client read a truncated stream as complete: %q", body)
	return string(body)
}

func requireStreamError(t *testing.T, g *sdkGateway, reason string) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, ev := range streamEvents(t, g, audit.OutcomeError) {
			if ev.Extra["reason"] == reason {
				return true
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond, "no error audit event with reason %q", reason)
}

func TestStreamHandler_IdleTimeoutEndsTheStream(t *testing.T) {
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	g.h.srv.opts.StreamIdleTimeout = 150 * time.Millisecond
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	assert.Equal(t, "data: first\n\n", requireAbortedStream(t, resp))
	requireStreamError(t, g, "idle_timeout")
}

func TestStreamHandler_TotalCapEndsTheStream(t *testing.T) {
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for range 50 {
			if _, err := io.WriteString(w, "data: 0123456789\n\n"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
		<-r.Context().Done()
	})
	g.h.srv.opts.StreamMaxBytes = 200
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	got := requireAbortedStream(t, resp)
	assert.Less(t, len(got), 400)
	requireStreamError(t, g, "stream_too_large")
}

func TestStreamHandler_OversizedFrameEndsTheStream(t *testing.T) {
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: ok\n\n")
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "data: "+strings.Repeat("a", 4096))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	rt, ok := g.h.srv.router.Match(http.MethodPost, "/sdk/openai/v1/chat/completions")
	require.True(t, ok)
	rt.MaxBodyBytes = 1024
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	assert.Equal(t, "data: ok\n\n", requireAbortedStream(t, resp))
	requireStreamError(t, g, "frame_too_large")
}

func TestStreamHandler_ClientDisconnectCancelsTheUpstream(t *testing.T) {
	cancelled := make(chan struct{})
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(cancelled)
	})
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.url+"/sdk/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+jwtStr)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	buf := make([]byte, len("data: first\n\n"))
	_, err = io.ReadFull(resp.Body, buf)
	require.NoError(t, err)
	cancel()
	_ = resp.Body.Close()
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream request was not cancelled when the client left")
	}
	assert.Empty(t, streamEvents(t, g, audit.OutcomeError), "a client leaving is not an error")
}

func gatewayCallEvents(t *testing.T, g *sdkGateway) []audit.Event {
	t.Helper()
	var got []audit.Event
	for _, ev := range g.h.events(t) {
		if ev.Action == audit.ActionGatewayCall {
			got = append(got, ev)
		}
	}
	return got
}

// TestStreamHandler_OneAuditEventPerStreamedCall: however the stream ends,
// exactly one gateway_call row is written for it.
func TestStreamHandler_OneAuditEventPerStreamedCall(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		setup   func(*sdkGateway)
		reason  string
		outcome audit.Outcome
	}{
		{"complete", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: a\n\n")
		}, nil, "ok", audit.OutcomeOK},
		{"idle", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: a\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}, func(g *sdkGateway) { g.h.srv.opts.StreamIdleTimeout = 100 * time.Millisecond }, "idle_timeout", audit.OutcomeError},
		{"duration", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			for {
				if _, err := io.WriteString(w, "data: a\n\n"); err != nil {
					return
				}
				w.(http.Flusher).Flush()
				select {
				case <-time.After(20 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
			}
		}, func(g *sdkGateway) { g.h.srv.opts.StreamMaxDuration = 200 * time.Millisecond }, "stream_duration", audit.OutcomeError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, _, jwtStr := streamGateway(t, tc.handler)
			if tc.setup != nil {
				tc.setup(g)
			}
			resp, err := streamRequest(t, g, jwtStr)
			require.NoError(t, err)
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			require.Eventually(t, func() bool { return len(gatewayCallEvents(t, g)) >= 1 }, 5*time.Second, 10*time.Millisecond)
			time.Sleep(100 * time.Millisecond)
			evs := gatewayCallEvents(t, g)
			require.Len(t, evs, 1)
			assert.Equal(t, tc.outcome, evs[0].Outcome)
			assert.Equal(t, tc.reason, evs[0].Extra["reason"])
			assert.Equal(t, true, evs[0].Extra["streamed"])
			assert.Contains(t, evs[0].Extra, "bytes_sent")
			assert.Contains(t, evs[0].Extra, "duration_ms")
		})
	}
}

func TestStreamEndReason(t *testing.T) {
	cw := func(err error) error { return &clientWriteError{err} }
	for _, tc := range []struct {
		name                         string
		err                          error
		idle, duration, clientClosed bool
		want                         string
	}{
		{"clean", nil, false, false, false, "ok"},
		{"write deadline", cw(os.ErrDeadlineExceeded), false, false, false, "write_timeout"},
		{"write error", cw(errors.New("broken pipe")), false, false, false, "client_disconnect"},
		{"frame", errFrameTooLarge, false, false, false, "frame_too_large"},
		{"total", errStreamTooLarge, false, false, false, "stream_too_large"},
		{"duration", context.Canceled, true, true, false, "stream_duration"},
		{"idle", context.Canceled, true, false, false, "idle_timeout"},
		{"duration then clean close", nil, false, true, false, "stream_duration"},
		{"idle then clean close", nil, true, false, false, "idle_timeout"},
		{"client left", context.Canceled, false, false, true, "client_disconnect"},
		{"upstream", errors.New("reset"), false, false, false, "upstream_read_error"},
	} {
		assert.Equal(t, tc.want, streamEndReason(tc.err, tc.idle, tc.duration, tc.clientClosed), tc.name)
	}
}

// TestStreamHandler_PrettyJSONStaysBuffered: a gzip-served, chunked,
// pretty-printed JSON reply is redacted as the document it is, and keeps the
// MaxBodyBytes limit instead of the stream cap.
func TestStreamHandler_PrettyJSONStaysBuffered(t *testing.T) {
	doc := "{\n  \"user\": {\n    \"name\": \"ada\",\n    \"credentials\": {\n      \"password\": \"hunter2hunter2\",\n      \"api_key\": \"abcdefghijklmnop\"\n    }\n  },\n" +
		"  \"note\": \"-----BEGIN PRIVATE KEY-----\\nMIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEAAkEAq7BFUpkGp3+LQmlQ\\n-----END PRIVATE KEY-----\"\n}\n"
	serve := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			var b bytes.Buffer
			zw := gzip.NewWriter(&b)
			_, _ = io.WriteString(zw, body)
			_ = zw.Close()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			half := b.Len() / 2
			_, _ = w.Write(b.Bytes()[:half])
			w.(http.Flusher).Flush()
			_, _ = w.Write(b.Bytes()[half:])
		}
	}
	g, _, jwtStr := streamGateway(t, serve(doc))
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	for _, leak := range []string{"hunter2hunter2", "abcdefghijklmnop", "MIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAw"} {
		assert.NotContains(t, string(body), leak)
	}
	for _, ev := range gatewayCallEvents(t, g) {
		assert.NotContains(t, ev.Extra, "streamed", "plain JSON is not a stream")
	}

	// A body over MaxBodyBytes is cut at the limit, as for any buffered response
	// on a route that is not a custom secret.
	g, _, jwtStr = streamGateway(t, serve(`{"pad":"`+strings.Repeat("x", 4096)+`"}`))
	rt, ok := g.h.srv.router.Match(http.MethodPost, "/sdk/openai/v1/chat/completions")
	require.True(t, ok)
	rt.MaxBodyBytes = 1024
	resp, err = streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.LessOrEqual(t, len(body), 1024)
	assert.Less(t, len(body), 4096)
}

func TestStreamHandler_HeadersBeforeTheFirstBodyByte(t *testing.T) {
	release := make(chan struct{})
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, "data: late\n\n")
		_ = zw.Close()
	})
	got := make(chan *http.Response, 1)
	go func() {
		resp, err := streamRequest(t, g, jwtStr)
		if err == nil {
			got <- resp
		}
	}()
	select {
	case resp := <-got:
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		close(release)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, "data: late\n\n", string(body))
	case <-time.After(5 * time.Second):
		t.Fatal("response headers waited for the first body byte")
	}
}

func TestStreamHandler_EmptyGzipBodyIsAnEmptyStream(t *testing.T) {
	g, _, jwtStr := streamGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
	})
	resp, err := streamRequest(t, g, jwtStr)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, body)
}

func TestRelayStream_SSEPayloadsAreRedactedAsJSON(t *testing.T) {
	cfg := streamTestConfig(streamSSE)
	in := "event: m\ndata: {\"user\":{\"password\":\"hunter2hunter2\"},\ndata: \"n\":1}\n\n" +
		"data: {\"cred\":{\"api_key\":\"abcdefghijkl\"}}\r\n\r\n" +
		"id: 7\ndata: plain text\n\n"
	got := relayTo(t, strings.NewReader(in), "", registry.AuthPlacement{}, cfg)
	assert.NotContains(t, got, "hunter2hunter2")
	assert.NotContains(t, got, "abcdefghijkl")
	assert.Contains(t, got, "event: m\n")
	assert.Contains(t, got, "id: 7\ndata: plain text\n\n")
	for _, frame := range strings.Split(strings.TrimSpace(strings.ReplaceAll(got, "\r\n", "\n")), "\n\n") {
		for _, line := range strings.Split(frame, "\n") {
			assert.Regexp(t, `^(data:.*|event: .*|id: .*)$`, line, "framing intact in %q", got)
		}
	}
}

// TestClientWriter_DeadlineIsSetBeforeEveryWrite: a large frame after a long
// quiet gap is not cut off by a deadline set at the previous flush.
func TestClientWriter_DeadlineIsSetBeforeEveryWrite(t *testing.T) {
	var werr error
	done := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defer close(done)
		timer := time.NewTimer(time.Hour)
		defer timer.Stop()
		cw := &clientWriter{w: w, rc: http.NewResponseController(w), timer: timer, idle: time.Hour}
		_, _ = cw.Write([]byte("first"))
		_ = cw.flush()
		time.Sleep(600 * time.Millisecond) // longer than the server's write timeout
		_, werr = cw.Write(bytes.Repeat([]byte("x"), 1<<16))
		if werr == nil {
			werr = cw.flush()
		}
	}))
	srv.Config.WriteTimeout = 300 * time.Millisecond
	srv.Start()
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	<-done
	require.NoError(t, werr)
	assert.Equal(t, 5+1<<16, len(body))
}
