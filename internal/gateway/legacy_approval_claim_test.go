package gateway_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// approvalRootTestServer starts a gateway server with a given signing key.
func approvalRootTestServer(t *testing.T, key []byte, storePath string) (port int, cancel func()) {
	t.Helper()
	port = freePort(t)
	srv, err := gateway.New(gateway.ServerOptions{
		Bind:           fmt.Sprintf("127.0.0.1:%d", port),
		SigningKey:     key,
		ApprovalsDir:   filepath.Dir(storePath) + "/approvals",
		TokenStorePath: storePath,
		Env:            llmcontext.DefaultLookup,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, ctxCancel := context.WithCancel(context.Background())
	go srv.Serve(ctx) //nolint:errcheck
	time.Sleep(50 * time.Millisecond)
	return port, ctxCancel
}

// doApprovalRootRequest fires a POST to a sandboxed route.
func doApprovalRootRequest(t *testing.T, port int, jwtStr, path string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST",
		fmt.Sprintf("http://127.0.0.1:%d%s", port, path),
		strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+jwtStr)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	return resp
}

// readBody reads and closes response body; returns status + error json field.
func readBody(t *testing.T, resp *http.Response) (int, string) {
	t.Helper()
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	code := ""
	// minimal parse: find "error":"..."
	body := string(b)
	if idx := strings.Index(body, `"error":"`); idx >= 0 {
		rest := body[idx+9:]
		if end := strings.Index(rest, `"`); end >= 0 {
			code = rest[:end]
		}
	}
	return resp.StatusCode, code
}

// A token signed with the gateway key that still carries a hardware approval
// claim from an older release is refused at the door, before any route runs.
func TestGateway_RefusesLegacyApprovalClaim(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	storePath := filepath.Join(t.TempDir(), "tokens.json")

	_, tok, err := token.Mint(token.TokenSpec{
		Actor:        "llm-actor",
		Capabilities: []string{"sentry.error_reporting"},
		TTL:          1 * time.Hour,
		LLMSession:   true,
		SigningKey:   key,
		StorePath:    storePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, claim := range []string{"apv_root_hmac", "apv_exp", "apv_two_person", "apv_root_hmacs"} {
		var value any = "deadbeef"
		switch claim {
		case "apv_two_person":
			value = true
		case "apv_root_hmacs":
			value = []string{"a", "b"}
		}
		crafted, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"jti":         tok.ID,
			"iat":         time.Now().Unix(),
			"exp":         time.Now().Add(time.Hour).Unix(),
			"actor":       "llm-actor",
			"caps":        []string{"sentry.error_reporting"},
			"llm_session": true,
			claim:         value,
		}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		port, cancel := approvalRootTestServer(t, key, storePath)
		status, code := readBody(t, doApprovalRootRequest(t, port, crafted, "/api/sentry/error_reporting"))
		cancel()
		if status != http.StatusUnauthorized || code != "token_approval_claim_unsupported" {
			t.Errorf("%s: got %d %q, want 401 token_approval_claim_unsupported", claim, status, code)
		}
	}
}

// TestGateway_LLMSession_NormalFlow verifies that a plain llm_session token is
// not refused as a legacy approval token.
func TestGateway_LLMSession_NormalFlow(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "tokens.json")

	jwtStr, _, err := token.Mint(token.TokenSpec{
		Actor:        "llm-actor",
		Capabilities: []string{"sentry.error_reporting"},
		TTL:          1 * time.Hour,
		LLMSession:   true,
		SigningKey:   key,
		StorePath:    storePath,
	})
	if err != nil {
		t.Fatal(err)
	}

	port, cancel := approvalRootTestServer(t, key, storePath)
	defer cancel()

	resp := doApprovalRootRequest(t, port, jwtStr, "/api/sentry/error_reporting")
	status, errCode := readBody(t, resp)
	if errCode == "token_approval_claim_unsupported" {
		t.Errorf("plain LLM session refused as a legacy approval token: %d", status)
	}
}
