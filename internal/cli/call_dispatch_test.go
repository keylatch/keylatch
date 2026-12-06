package cli

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
	"github.com/spf13/cobra"
)

func ccConnectNoTest(t *testing.T, provider, secret string) {
	t.Helper()
	if _, errOut, err := ccRun(t, secret, "connection", "add", provider, "-f", "api_key=@-", "--no-test"); err != nil {
		t.Fatalf("connect %s: %v (%s)", provider, err, errOut)
	}
}

func TestCCCall_TextRedactsResponse(t *testing.T) {
	up := ccProvider(t, "cccall")
	secret := ccSecret("call")
	ccConnectNoTest(t, "cccall", secret)

	leaked := "s" + "k-" + strings.Repeat("Ab1Cd2", 6)
	up.body = `{"data":[{"id":"m1"}],"echo":"` + leaked + `"}`

	out, errOut, err := ccRun(t, "", "run", "cccall", "--action", "list-models", "--no-daemon-start", "--runtime", "gateway")
	if err != nil {
		t.Fatalf("call: %v (%s)", err, errOut)
	}
	if !strings.Contains(out, `"id":"m1"`) {
		t.Fatalf("stdout missing body: %q", out)
	}
	if strings.Contains(out, leaked) || !strings.Contains(out, "[REDACTED:") {
		t.Fatalf("response body not redacted: %q", out)
	}
	ccAssertNoLeak(t, secret, out, errOut)
	if auths, paths := up.seen(); len(auths) != 1 || auths[0] != "Bearer "+secret || paths[0] != "/v1/models" {
		t.Fatalf("upstream saw auth=%q paths=%q", auths, paths)
	}
}

func ccCmdBuffers() (*cobra.Command, *bytes.Buffer, *bytes.Buffer) {
	c := &cobra.Command{}
	var out, errb bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&errb)
	return c, &out, &errb
}

func TestCCPrintStructuredError(t *testing.T) {
	c, out, errb := ccCmdBuffers()
	printStructuredError(c, true, "action_not_found", "no such action", "try --list")
	var parsed map[string]map[string]string
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("json: %v (%q)", err, out.String())
	}
	if parsed["error"]["code"] != "action_not_found" || parsed["error"]["message"] != "no such action" || parsed["error"]["hint"] != "try --list" {
		t.Fatalf("parsed = %v", parsed)
	}
	if errb.Len() != 0 {
		t.Fatalf("json mode wrote to stderr: %q", errb.String())
	}

	c, out, errb = ccCmdBuffers()
	printStructuredError(c, false, "x", "boom", "do this")
	if errb.String() != "Error: boom\n  do this\n" || out.Len() != 0 {
		t.Fatalf("human = %q / %q", errb.String(), out.String())
	}

	c, _, errb = ccCmdBuffers()
	printStructuredError(c, false, "x", "boom", "")
	if errb.String() != "Error: boom\n" {
		t.Fatalf("human without hint = %q", errb.String())
	}
}

func TestCCPrintCallResultJSON_StripsAuthorization(t *testing.T) {
	c, out, _ := ccCmdBuffers()
	h := http.Header{}
	h.Set("Authorization", "Bearer "+ccSecret("hdr"))
	h.Set("X-Request-Id", "r1")
	printCallResultJSON(c, 201, 7, []byte(`[1,2]`), h, true)
	if strings.Contains(out.String(), ccSecret("hdr")) || strings.Contains(strings.ToLower(out.String()), "authorization") {
		t.Fatalf("authorization header leaked: %q", out.String())
	}
	var line struct {
		StatusCode int                 `json:"status_code"`
		DurationMs int64               `json:"duration_ms"`
		Body       json.RawMessage     `json:"body"`
		Headers    map[string][]string `json:"headers"`
	}
	if err := json.Unmarshal(out.Bytes(), &line); err != nil {
		t.Fatalf("json: %v", err)
	}
	if line.StatusCode != 201 || line.DurationMs != 7 || string(line.Body) != "[1,2]" || line.Headers["X-Request-Id"][0] != "r1" {
		t.Fatalf("line = %+v", line)
	}
}

func TestCCEmitCallMetaLog_OnlyAllowlistedFields(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	emitCallMetaLog("chat", &registry.GatewayAction{
		MaskingProfile: "strict",
		AllowedFields:  []string{"id"},
		RequiredScopes: []string{"read"},
		LLMSessionDeny: true,
	}, registry.ExchangeStaticGatewayOnly)

	var rec struct {
		Msg      string `json:"msg"`
		Metadata string `json:"metadata"`
	}
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("log json: %v (%q)", err, buf.String())
	}
	if rec.Msg != "keylatch run --action metadata" {
		t.Fatalf("msg = %q", rec.Msg)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(rec.Metadata), &meta); err != nil {
		t.Fatalf("metadata json: %v", err)
	}
	for k := range meta {
		if !callMetaAllowedFields[k] {
			t.Errorf("non-allowlisted key %q logged", k)
		}
	}
	if meta["action"] != "chat" || meta["exchange_strategy"] != "static_gateway_only" || meta["masking_profile"] != "strict" || meta["llm_session_deny"] != true {
		t.Fatalf("metadata = %v", meta)
	}
}
