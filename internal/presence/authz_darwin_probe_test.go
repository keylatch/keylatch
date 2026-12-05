//go:build darwin

package presence

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// These probes settle how Authorization Services behaves when the root helper
// starts a prompt program inside a user's login session (`launchctl asuser`):
// whether root there is granted a right that asks for authentication, and
// whether the dialog appears in the user's session and names the account that
// answered. They build a small unsigned C program, so they need the Xcode
// command line tools and administrator rights (sudo without a password
// prompt). They never run unless asked:
//
//	KEYLATCH_PRESENCE_PROBE=1 go test ./internal/presence -run Authz -v
//	    Checks, with no dialog, that a root process in the user's session is
//	    not granted a right that needs the session owner. Safe for a hosted CI
//	    runner that has a logged-in user.
//	KEYLATCH_PRESENCE_PROBE=interactive go test ./internal/presence -run AuthzDialog -v
//	    Shows the real dialog in the login session. Run it as a standard
//	    (non-admin) account, answer with that account's password and, on a
//	    Touch ID Mac, once more with Touch ID; run it over SSH and confirm it is
//	    refused without hanging.

const (
	probeEnv   = "KEYLATCH_PRESENCE_PROBE"
	probeRight = "dev.keylatch.presence.probe"
)

const authzProbeSource = `
#include <Security/Security.h>
#include <Security/AuthSession.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 5 || strcmp(argv[1], "eval") != 0) return 2;
	SecuritySessionId sid = 0;
	SessionAttributeBits attrs = 0;
	SessionGetInfo(callerSecuritySession, &sid, &attrs);
	printf("euid=%d session=%u graphic=%d\n", (int)geteuid(), (unsigned)sid, (attrs & sessionHasGraphicAccess) != 0);
	fflush(stdout);

	AuthorizationRef ref = NULL;
	OSStatus st = AuthorizationCreate(NULL, NULL, kAuthorizationFlagDefaults, &ref);
	if (st != errAuthorizationSuccess) { printf("create_status=%d\n", (int)st); return 1; }
	AuthorizationItem item = { argv[2], 0, NULL, 0 };
	AuthorizationRights rights = { 1, &item };
	AuthorizationItem envItem = { kAuthorizationEnvironmentPrompt, strlen(argv[4]), argv[4], 0 };
	AuthorizationEnvironment env = { 1, &envItem };
	AuthorizationFlags flags = kAuthorizationFlagExtendRights;
	if (strcmp(argv[3], "1") == 0) flags |= kAuthorizationFlagInteractionAllowed;
	st = AuthorizationCopyRights(ref, &rights, &env, flags, NULL);
	printf("copy_rights_status=%d\n", (int)st);
	AuthorizationItemSet *info = NULL;
	if (st == errAuthorizationSuccess && AuthorizationCopyInfo(ref, kAuthorizationEnvironmentUsername, &info) == errAuthorizationSuccess && info) {
		for (UInt32 i = 0; i < info->count; i++) {
			char name[256] = {0};
			size_t n = info->items[i].valueLength;
			if (n > 0 && n < sizeof name) {
				memcpy(name, info->items[i].value, n);
				struct passwd *pw = getpwnam(name);
				if (pw) printf("authenticated_uid=%d\n", (int)pw->pw_uid);
			}
		}
		AuthorizationFreeItemSet(info);
	}
	AuthorizationFree(ref, kAuthorizationFlagDestroyRights);
	fflush(stdout);
	return st == errAuthorizationSuccess ? 0 : 1;
}
`

const (
	authzSuccess               = 0
	authzInteractionNotAllowed = -60007
)

type authzProbe struct {
	t   *testing.T
	bin string
}

func newAuthzProbe(t *testing.T) *authzProbe {
	t.Helper()
	if os.Getenv(probeEnv) == "" {
		t.Skip("Presence probe is off; set KEYLATCH_PRESENCE_PROBE=1 to check the macOS authorization dialog from a root process in the user's session.")
	}
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("The authorization probe needs a C compiler; install the Xcode command line tools.")
	}
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Skip("The authorization probe needs administrator rights without a password prompt; run it from an admin terminal after `sudo -v`.")
	}
	dir, err := os.MkdirTemp("/private/tmp", "keylatch-probe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // root runs the probe from here
		t.Fatal(err)
	}
	src := filepath.Join(dir, "probe.c")
	if err := os.WriteFile(src, []byte(authzProbeSource), 0o644); err != nil { //nolint:gosec // see above
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "authzprobe")
	if out, err := exec.Command("cc", "-Wno-deprecated-declarations", "-o", bin, src, "-framework", "Security").CombinedOutput(); err != nil {
		t.Fatalf("building the probe failed: %v\n%s", err, out)
	}
	return &authzProbe{t: t, bin: bin}
}

func sudo(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("sudo", append([]string{"-n"}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("sudo %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// defineRight installs the probe right with a built-in rule and removes it when
// the test ends.
func (p *authzProbe) defineRight(rule string) {
	p.t.Helper()
	sudo(p.t, "security", "authorizationdb", "write", probeRight, rule)
	p.t.Cleanup(func() { _ = exec.Command("sudo", "-n", "security", "authorizationdb", "remove", probeRight).Run() })
}

// evalAsRootInSession runs the probe as root inside the current user's session,
// the way the helper starts its prompt program, and returns what it printed.
func (p *authzProbe) evalAsRootInSession(interact, prompt string) []string {
	p.t.Helper()
	uid := strconv.Itoa(os.Getuid())
	out, err := exec.Command("sudo", "-n", "launchctl", "asuser", uid, p.bin, "eval", probeRight, interact, prompt).CombinedOutput()
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if err != nil && !strings.Contains(string(out), "copy_rights_status=") {
		p.t.Skipf("A root process could not be started in this user's login session (no login session on this machine?): %v\n%s", err, out)
	}
	return lines
}

func field(lines []string, key string) (string, bool) {
	for _, l := range lines {
		for _, f := range strings.Fields(l) {
			if v, ok := strings.CutPrefix(f, key+"="); ok {
				return v, true
			}
		}
	}
	return "", false
}

// TestAuthzRootInSessionIsNotGrantedWithoutAnswer settles that a root process
// started inside the user's session is not granted a right that asks the
// session owner to authenticate: a fresh authorization needs interaction, and
// a right with the allow rule is granted without naming anyone.
func TestAuthzRootInSessionIsNotGrantedWithoutAnswer(t *testing.T) {
	p := newAuthzProbe(t)

	p.defineRight("authenticate-session-owner")
	got := p.evalAsRootInSession("0", "keylatch probe")
	t.Logf("session-owner rule, no interaction: %s", strings.Join(got, " | "))
	if v, _ := field(got, "euid"); v != "0" {
		t.Fatalf("the probe did not run as root: %v", got)
	}
	if v, _ := field(got, "copy_rights_status"); v != fmt.Sprint(authzInteractionNotAllowed) {
		t.Fatalf("root in the session was granted a right that needs the session owner, or it was refused another way (status %q): %v", v, got)
	}

	sudo(t, "security", "authorizationdb", "write", probeRight, "allow")
	got = p.evalAsRootInSession("0", "keylatch probe")
	if v, _ := field(got, "copy_rights_status"); v != fmt.Sprint(authzSuccess) {
		t.Fatalf("a right with the allow rule was not granted (status %q): %v", v, got)
	}
	if _, named := field(got, "authenticated_uid"); named {
		t.Fatalf("a right with the allow rule named someone: %v", got)
	}
}

// TestAuthzDialog shows the real dialog, from a root process in the user's
// session with the broker-style prompt. In the login session the dialog must
// appear with that text, and a correct password (or Touch ID) must grant the
// right and name the account that answered. Over SSH, with no graphic session,
// it must be refused without hanging.
func TestAuthzDialog(t *testing.T) {
	if os.Getenv(probeEnv) != "interactive" {
		t.Skip("The authorization dialog probe is off; set KEYLATCH_PRESENCE_PROBE=interactive and run it where someone can answer the dialog.")
	}
	p := newAuthzProbe(t)
	p.defineRight("authenticate-session-owner")
	t.Log("A dialog should appear now if this is the login session: it must read 'Requested by a probe - test: approve a test operation'. Answer it with this account's password; run again and answer with Touch ID if this Mac has it.")
	got := p.evalAsRootInSession("1", "Requested by a probe - test: approve a test operation")
	t.Logf("result: %s", strings.Join(got, " | "))
	status, _ := field(got, "copy_rights_status")
	graphic, _ := field(got, "graphic")
	if graphic != "1" {
		if status == "" || status == fmt.Sprint(authzSuccess) {
			t.Fatalf("with no graphic session the right was not refused (status %q): %v", status, got)
		}
		return
	}
	if status != fmt.Sprint(authzSuccess) {
		t.Fatalf("the dialog did not grant the right (status %q; cancelled or not shown): %v", status, got)
	}
	if v, _ := field(got, "authenticated_uid"); v != strconv.Itoa(os.Getuid()) {
		t.Fatalf("the account that authenticated was %q, want this account (%d): %v", v, os.Getuid(), got)
	}
}
