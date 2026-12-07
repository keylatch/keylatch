package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/broker"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

func runBrokerStatus(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newBrokerStatusCmd()
	cmd.Flags().Bool("json", false, "")
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func inUserMode(t *testing.T) {
	t.Helper()
	prev := brokerInstalled
	brokerInstalled = func(llmcontext.Lookup) bool { return false }
	t.Cleanup(func() { brokerInstalled = prev })
}

// From the CLI the token cache is in another process. In in-user mode the
// command reports that mode and exits 0 instead of failing on the cache.
func TestBrokerStatus_InUserWithoutTokenCachePrintsStatus(t *testing.T) {
	inUserMode(t)
	cdUseBroker(t, &cdFakeBroker{listErr: errCdOutOfProcess})

	out, err := runBrokerStatus(t)
	if err != nil {
		t.Fatalf("broker status: %v", err)
	}
	for _, want := range []string{"mode: in-user", "in-user mode:", "keylatch gateway status"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q lacks %q", out, want)
		}
	}

	out, err = runBrokerStatus(t, "--json")
	if err != nil {
		t.Fatalf("broker status --json: %v", err)
	}
	var got brokerStatusOutput
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if got.Daemon.Mode != "in-user" || got.Grants == nil || len(got.Grants) != 0 || got.Total != 0 {
		t.Fatalf("json = %+v, want in-user with an empty grant list", got)
	}
}

// A process that holds the cache still lists the grants.
func TestBrokerStatus_InUserWithTokenCacheListsGrants(t *testing.T) {
	inUserMode(t)
	now := time.Now()
	cdUseBroker(t, &cdFakeBroker{grants: []*broker.Grant{{
		Provider: "openrouter", ActorHMAC: "hmac-1", ScopedTokenID: "tok-1",
		ExpiresAt: now.Add(time.Hour), InsertedAt: now,
	}}})

	out, err := runBrokerStatus(t)
	if err != nil {
		t.Fatalf("broker status: %v", err)
	}
	if !strings.Contains(out, "tok-1") || !strings.Contains(out, "openrouter") {
		t.Fatalf("output %q lacks the grant", out)
	}
}

// Any other cache error is still reported.
func TestBrokerStatus_InUserCacheErrorFails(t *testing.T) {
	inUserMode(t)
	cdUseBroker(t, &cdFakeBroker{listErr: errors.New("cache broken")})

	if _, err := runBrokerStatus(t); err == nil || !strings.Contains(err.Error(), "cache broken") {
		t.Fatalf("err = %v, want the cache error", err)
	}
}
