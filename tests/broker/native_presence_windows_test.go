//go:build broker && windows

package broker_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// platformsNativePresence checks the unsigned Windows broker: the service runs
// as its virtual account, the secure-prompt and sandbox helpers are on-demand
// LocalSystem services that only the keylatch broker service may start, a request with nobody to
// answer the prompt is refused within the timeout, and an install over the
// running broker (an upgrade) leaves the device root usable.
func platformsNativePresence(t *testing.T, b *brokertest.Broker) {
	before := b.Status(t)
	if !strings.HasPrefix(before.Daemon.Presence, "windows-account") {
		t.Fatalf("presence = %q, want windows-account", before.Daemon.Presence)
	}
	if out, err := exec.Command("sc.exe", "qc", "keylatch").CombinedOutput(); err != nil || !strings.Contains(string(out), `NT SERVICE\keylatch`) {
		t.Fatalf("the service does not run as NT SERVICE\\keylatch: %v\n%s", err, out)
	}

	for _, name := range []string{"keylatch-prompt", "keylatch-sandbox"} {
		t.Run(name+" helper service", func(t *testing.T) { helperInstalled(t, name) })
	}
	t.Run("no one answers the prompt", func(t *testing.T) { unansweredPromptIsRefused(t, b) })

	keylatch := filepath.Join(os.Getenv("ProgramFiles"), "Keylatch", "keylatch.exe")
	if res := b.Privileged(t, keylatch, "setup", "broker"); res.Code != 0 {
		t.Fatalf("installing over the running broker exited %d:\n%s", res.Code, res.Output())
	}
	after := b.Status(t)
	if !after.Daemon.Reachable || after.Daemon.KeyID != before.Daemon.KeyID {
		t.Fatalf("after the upgrade the broker is reachable=%v with key %q, want key %q", after.Daemon.Reachable, after.Daemon.KeyID, before.Daemon.KeyID)
	}
	for _, name := range []string{"keylatch-prompt", "keylatch-sandbox"} {
		t.Run(name+" helper service after the upgrade", func(t *testing.T) { helperInstalled(t, name) })
	}
}

// acePrincipal pulls the trustee out of each ACE of an SDDL string.
var acePrincipal = regexp.MustCompile(`\(([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*)\)`)

// helperInstalled checks the helper service's account, start type and
// access control: SYSTEM, administrators and the keylatch broker service's SID, nobody
// else.
func helperInstalled(t *testing.T, name string) {
	out, err := exec.Command("sc.exe", "qc", name).CombinedOutput()
	if err != nil {
		t.Fatalf("the %s helper service is not installed: %v\n%s", name, err, out)
	}
	qc := string(out)
	if !strings.Contains(qc, "LocalSystem") || !strings.Contains(qc, "DEMAND_START") {
		t.Fatalf("the %s helper must be an on-demand LocalSystem service:\n%s", name, qc)
	}
	if state, _ := exec.Command("sc.exe", "query", name).CombinedOutput(); !strings.Contains(string(state), "STOPPED") && !strings.Contains(string(state), "RUNNING") {
		t.Fatalf("the %s helper is in an unexpected state:\n%s", name, state)
	}

	sd, err := exec.Command("sc.exe", "sdshow", name).CombinedOutput()
	if err != nil {
		t.Fatalf("sc sdshow: %v\n%s", err, sd)
	}
	svcSID := strings.TrimSpace(string(mustServiceSID(t)))
	var sawService bool
	// Only the access list grants anything; the audit list that may follow
	// it (S:) names whose access is logged.
	dacl, _, _ := strings.Cut(string(sd), "S:")
	for _, m := range acePrincipal.FindAllStringSubmatch(dacl, -1) {
		trustee := m[6]
		switch {
		case trustee == "SY" || trustee == "BA":
		case trustee == svcSID:
			sawService = true
			if m[1] != "A" || !strings.Contains(m[3], "RP") || strings.Contains(m[3], "DC") || strings.Contains(m[3], "GA") {
				t.Errorf("the keylatch broker service's ACE %q is not just start, stop and query", m[0])
			}
		default:
			t.Errorf("%s has access to the %s helper service: %s", trustee, name, sd)
		}
	}
	if !sawService {
		t.Fatalf("the keylatch broker service's SID %s has no right to start the %s helper: %s", svcSID, name, sd)
	}
}

// mustServiceSID asks Windows for the SID of NT SERVICE\keylatch.
func mustServiceSID(t *testing.T) []byte {
	t.Helper()
	out, err := exec.Command("sc.exe", "showsid", "keylatch").CombinedOutput()
	if err != nil {
		t.Fatalf("sc showsid: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.Contains(k, "SERVICE SID") {
			return []byte(strings.TrimSpace(v))
		}
	}
	t.Fatalf("no service SID in:\n%s", out)
	return nil
}

// unansweredPromptIsRefused asks for a privileged change with nobody to type a
// password: the broker shows the secure prompt in the runner's session, or finds
// no session that can show it, and in both cases refuses within the prompt's
// timeout.
func unansweredPromptIsRefused(t *testing.T, b *brokertest.Broker) {
	b.SeedUserStore(t, "sk-brokertest-presence-value")
	start := time.Now()
	res := b.Adopt(t)
	if res.Code == 0 {
		t.Fatalf("adopt succeeded with nobody to answer the password prompt:\n%s", res.Output())
	}
	if took := time.Since(start); took > 3*time.Minute {
		t.Fatalf("the refusal took %v, longer than the prompt's timeout", took)
	}
	// The prompt reached the helper: the refusal is an unanswered or cancelled
	// prompt, not the broker failing to see the requester's session.
	out := res.Output()
	if strings.Contains(out, "not in an interactive session") {
		t.Fatalf("the broker did not pass the requester's session to the prompt helper:\n%s", out)
	}
	if !strings.Contains(out, "nobody answered the password prompt") && !strings.Contains(out, "password prompt was cancelled") {
		t.Fatalf("the refusal is neither a timeout nor a cancel:\n%s", out)
	}
	if strings.Contains(res.Output(), "sk-brokertest-presence-value") {
		t.Fatal("the secret value reached the output")
	}
}
