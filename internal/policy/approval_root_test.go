package policy_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/policy"
)

func TestCheck_RuleWithApprovalRootReqIsRefused(t *testing.T) {
	var rule policy.Rule
	body := `{"id":"rule-hardware","actor":"*","connections":["*"],"capabilities":["inject"],"approval_root_req":{"type":"any","any_of":["fido2"],"max_age_sec":300}}`
	if err := json.Unmarshal([]byte(body), &rule); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	rule.CreatedAt = time.Now()
	p := policy.Policy{SchemaVersion: 1, Mode: policy.ModeEnforcing, Rules: []policy.Rule{rule}}

	d := p.Check(policy.Request{Actor: "a", Connection: "c", Capability: "inject"})
	if d.Allow || d.ApprovalRequired {
		t.Fatalf("a rule with a hardware approval requirement must deny, got %+v", d)
	}
	if !strings.Contains(d.Reason, "hardware approval") {
		t.Fatalf("reason = %q", d.Reason)
	}
}
