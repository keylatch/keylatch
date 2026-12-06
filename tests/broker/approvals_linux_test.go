//go:build broker && linux

package broker_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// approvalEntry is the part of an approval the UI API returns that this test
// reads.
type approvalEntry struct {
	Token      string `json:"token"`
	Capability string `json:"capability"`
	Connection string `json:"connection"`
	Summary    string `json:"summary"`
	Digest     string `json:"digest"`
	Status     string `json:"status"`
}

// uiSession is a signed-in client of the UI server the suite runs as the user.
type uiSession struct {
	t      *testing.T
	base   string
	client *http.Client
	csrf   string
	proof  string
}

// signIn follows the one-time sign-in address, keeps the session proof its page
// carries and fetches the CSRF token, as the app does.
func signIn(t *testing.T, bootstrap string) *uiSession {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &uiSession{t: t, client: &http.Client{Jar: jar, Timeout: 60 * time.Second}}
	if i := strings.Index(bootstrap, "/__bootstrap"); i > 0 {
		s.base = bootstrap[:i]
	} else {
		t.Fatalf("the sign-in address %q is not a bootstrap address", bootstrap)
	}
	page, status := s.do(http.MethodGet, bootstrap, nil)
	if status != http.StatusOK {
		t.Fatalf("sign in: status %d: %s", status, page)
	}
	m := regexp.MustCompile(`<meta name="keylatch-proof" content="([0-9a-f]+)">`).FindSubmatch(page)
	if m == nil {
		t.Fatalf("sign in: the page carries no session proof: %s", page)
	}
	s.proof = string(m[1])
	body, status := s.do(http.MethodGet, s.base+"/api/csrf", nil)
	if status != http.StatusOK {
		t.Fatalf("csrf: status %d: %s", status, body)
	}
	var token struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(body, &token); err != nil || token.CSRF == "" {
		t.Fatalf("csrf: no token in %s", body)
	}
	s.csrf = token.CSRF
	return s
}

func (s *uiSession) do(method, url string, payload any) ([]byte, int) {
	s.t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			s.t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		s.t.Fatal(err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("X-CSRF-Token", s.csrf)
	}
	if s.proof != "" {
		req.Header.Set("X-Keylatch-Proof", s.proof)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return out, resp.StatusCode
}

// pendingRun waits for the approval a contained run opens and returns it.
func (s *uiSession) pendingRun(connection string) approvalEntry {
	s.t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		body, status := s.do(http.MethodGet, s.base+"/api/approvals", nil)
		if status != http.StatusOK {
			s.t.Fatalf("list approvals: status %d: %s", status, body)
		}
		var entries []approvalEntry
		if err := json.Unmarshal(body, &entries); err != nil {
			s.t.Fatalf("list approvals: %v: %s", err, body)
		}
		for _, e := range entries {
			if e.Status == "pending" && e.Capability == "run:contained" && e.Connection == connection {
				return e
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	s.t.Fatal("the contained run opened no approval request")
	return approvalEntry{}
}

// decide posts the decision and returns the status and the body. It logs
// nothing: a refusal is the expected answer for a session without the token, so
// the caller reports what it did not expect.
func (s *uiSession) decide(a approvalEntry, decision string) (int, string) {
	s.t.Helper()
	body, status := s.do(http.MethodPost, fmt.Sprintf("%s/api/approvals/%s/%s", s.base, a.Token, decision), map[string]string{"digest": a.Digest})
	return status, string(body)
}

// TestPlatformsContainedRunApprovedThroughTheUI starts a contained run whose
// policy asks for an approval, finds the request through the UI server's API as
// the app's inbox does, and decides it with the session cookie and CSRF token.
// An approved run goes on and runs contained; a denied one never starts.
//
// The UI server runs as the unprivileged user: the broker decides an approval
// only for the account that owns it, after a presence check. The broker CI
// answers the check with a polkit rule for that user. It runs in
// broker-platforms.yml on Linux; elsewhere the suite skips it (Setup says why).
func TestPlatformsContainedRunApprovedThroughTheUI(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the UI server helper is built with the go tool")
	}
	b := brokertest.Setup(t)
	b.RequirePresence(t)
	value := containedKey(t)
	b.SeedUserStore(t, value)
	key := brokertest.SeededConnection
	b.WritePolicy(t, key, `{"schema_version":2,"connection":"`+key+`","default":"deny","callers":{"host":{"allow":true,"runtimes":["contained"],"approval":"ask"},"human":{"allow":true,"runtimes":["contained"],"approval":"ask"},"agent":"deny","service":"deny"}}`)
	if res := b.Adopt(t); res.Code != 0 {
		t.Fatalf("broker adopt exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}
	project := b.ProjectDir(t)
	probe := b.BuildProbe(t, project)

	server := b.BuildGoProgram(t, project, "./tests/broker/uiserver", "uiserver", "broker")
	ui := signIn(t, b.StartAsUser(t, project, nil, server).FirstLine(t, 2*time.Minute))

	run := func() func() (brokertest.Result, error) {
		return b.RunContainedAsync(project, nil, key, probe, "env", "KEYLATCH_RUNTIME")
	}
	finished := func(wait func() (brokertest.Result, error)) <-chan brokertest.Result {
		done := make(chan brokertest.Result, 1)
		go func() {
			res, err := wait()
			if err != nil {
				res.Stderr += "\nstart: " + err.Error()
				res.Code = -1
			}
			done <- res
		}()
		return done
	}

	t.Run("an approved run proceeds", func(t *testing.T) {
		done := finished(run())
		pending := ui.pendingRun(key)
		for _, want := range []string{"runtime contained", filepath.Base(probe), "KEYLATCH_RUNTIME"} {
			if !strings.Contains(pending.Summary, want) {
				t.Fatalf("the request does not show %q for review:\n%s", want, pending.Summary)
			}
		}
		select {
		case res := <-done:
			t.Fatalf("the run ended before anyone approved it (exit %d):\n%s", res.Code, res.Output())
		case <-time.After(2 * time.Second):
		}
		if status, body := ui.decide(pending, "approve"); status != http.StatusOK {
			t.Fatalf("approve through the UI API: status %d: %s", status, body)
		}
		select {
		case res := <-done:
			if res.Code != 0 || !strings.Contains(res.Stdout, "KEYLATCH_RUNTIME=contained") {
				t.Fatalf("the approved run did not run contained (exit %d):\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
			}
			if strings.Contains(res.Output(), value) {
				t.Fatal("the real value reached the child")
			}
		case <-time.After(2 * time.Minute):
			t.Fatal("the run did not go on after the approval")
		}
	})

	t.Run("a denied run never starts", func(t *testing.T) {
		done := finished(run())
		pending := ui.pendingRun(key)
		if status, body := ui.decide(pending, "deny"); status != http.StatusOK {
			t.Fatalf("deny through the UI API: status %d: %s", status, body)
		}
		select {
		case res := <-done:
			if res.Code == 0 || strings.Contains(res.Stdout, "KEYLATCH_RUNTIME") {
				t.Fatalf("a denied run started (exit %d):\n%s", res.Code, res.Output())
			}
			if !strings.Contains(res.Output(), "denied") {
				t.Fatalf("the run ended (exit %d) without saying the approval was denied:\n%s", res.Code, res.Output())
			}
			audit := b.AuditTail(t, 200)
			if !strings.Contains(audit, "approval.denied") {
				t.Fatalf("the audit log has no approval.denied event:\n%s", audit)
			}
		case <-time.After(2 * time.Minute):
			t.Fatal("the denied run did not end")
		}
	})

	t.Run("a session without the token cannot decide", func(t *testing.T) {
		done := finished(run())
		pending := ui.pendingRun(key)
		forged := *ui
		forged.csrf = "not-the-token"
		if status, body := forged.decide(pending, "approve"); status != http.StatusForbidden {
			t.Fatalf("a decision without the CSRF token got status %d (%s), want %d", status, body, http.StatusForbidden)
		}
		if status, body := ui.decide(pending, "deny"); status != http.StatusOK {
			t.Fatalf("deny through the UI API: status %d: %s", status, body)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Minute):
			t.Fatal("the run did not end after its approval was denied")
		}
	})
}
