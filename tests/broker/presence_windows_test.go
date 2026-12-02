//go:build broker

package broker_test

import (
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// Another account's password grants nothing: the prompt answers at once with
// the other user's valid password, and the service refuses it because it is
// not the requester's, without waiting out the prompt.
func TestWindowsPresenceRefusesAnotherAccountsPassword(t *testing.T) {
	b := brokertest.Setup(t)
	// The control: the other account's password signs it in, so a refusal
	// below is the requester's account check, not a broken password. The
	// command is a program, not a cmd built-in, because the run quotes it.
	if res := b.AsOther(t, "whoami.exe"); res.Code != 0 {
		t.Fatalf("the other account could not sign in with its password (exit %d):\n%s", res.Code, res.Output())
	}
	b.AnswerPresenceAs(t, b.Other(t))
	b.SeedUserStore(t, "sk-brokertest-wrong-account-value")
	start := time.Now()
	res := b.Adopt(t)
	if res.Code == 0 {
		t.Fatalf("adopt succeeded with another account's password:\n%s", res.Output())
	}
	if took := time.Since(start); took > time.Minute {
		t.Fatalf("the refusal took %v: the prompt was waited out, not answered", took)
	}
	out := res.Output()
	if !strings.Contains(out, "password was not accepted") {
		t.Fatalf("the refusal is not the password check's:\n%s", out)
	}
	if strings.Contains(out, "sk-brokertest-wrong-account-value") {
		t.Fatal("the secret value reached the output")
	}
}
