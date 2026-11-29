//go:build darwin

package presence

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These probes settle how Authorization Services behaves when a background
// service (not a process in the user's login session) evaluates a right on an
// authorization the user's process created. They build a small unsigned C
// program, so they need the Xcode command line tools and administrator rights
// (sudo without a password prompt). They never run unless asked:
//
//	KEYLATCH_PRESENCE_PROBE=1 go test ./internal/presence -run Authz -v
//	    Checks that a background service running as another user can use the
//	    authorization, with no dialog. Safe for a hosted CI runner.
//	KEYLATCH_PRESENCE_PROBE=interactive go test ./internal/presence -run AuthzDialog -v
//	    Shows the real dialog. Run it once from the login session (the dialog
//	    must appear, accept password and, on a Touch ID Mac, Touch ID) and once
//	    over SSH (it must be refused, not hang).

const (
	probeEnv   = "KEYLATCH_PRESENCE_PROBE"
	probeRight = "dev.keylatch.presence.probe"
	probeLabel = "dev.keylatch.presence.probe"
)

const authzProbeSource = `
#include <Security/Security.h>
#include <Security/AuthSession.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void report_session(void) {
	SecuritySessionId sid = 0;
	SessionAttributeBits attrs = 0;
	OSStatus st = SessionGetInfo(callerSecuritySession, &sid, &attrs);
	printf("session_status=%d session=%u graphic=%d uid=%d\n", (int)st, (unsigned)sid,
	       (attrs & sessionHasGraphicAccess) != 0, (int)getuid());
	fflush(stdout);
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	report_session();
	if (strcmp(argv[1], "client") == 0) {
		AuthorizationRef ref = NULL;
		OSStatus st = AuthorizationCreate(NULL, NULL, kAuthorizationFlagDefaults, &ref);
		if (st != errAuthorizationSuccess) { printf("create_status=%d\n", (int)st); return 1; }
		AuthorizationExternalForm ext;
		st = AuthorizationMakeExternalForm(ref, &ext);
		if (st != errAuthorizationSuccess) { printf("externalize_status=%d\n", (int)st); return 1; }
		if (argc >= 4 && strcmp(argv[2], "preauth") == 0) {
			// What a hostile process of the user would do: evaluate the right
			// itself, answering the dialog, and hand the granted authorization on.
			AuthorizationItem item = { argv[3], 0, NULL, 0 };
			AuthorizationRights rights = { 1, &item };
			st = AuthorizationCopyRights(ref, &rights, NULL,
				kAuthorizationFlagExtendRights | kAuthorizationFlagInteractionAllowed, NULL);
			printf("preauth_status=%d\n", (int)st);
		}
		printf("form=");
		for (size_t i = 0; i < sizeof ext.bytes; i++) printf("%02x", (unsigned char)ext.bytes[i]);
		printf("\n");
		fflush(stdout);
		char b[64];
		while (read(0, b, sizeof b) > 0) {}
		AuthorizationFree(ref, kAuthorizationFlagDefaults);
		return 0;
	}
	if (strcmp(argv[1], "check") == 0 && argc == 6) {
		AuthorizationExternalForm ext;
		if (strlen(argv[2]) != 2 * sizeof ext.bytes) return 2;
		for (size_t i = 0; i < sizeof ext.bytes; i++) {
			unsigned v;
			sscanf(argv[2] + 2 * i, "%2x", &v);
			ext.bytes[i] = (char)v;
		}
		AuthorizationRef ref = NULL;
		OSStatus st = AuthorizationCreateFromExternalForm(&ext, &ref);
		printf("internalize_status=%d\n", (int)st);
		fflush(stdout);
		if (st != errAuthorizationSuccess) return 1;
		AuthorizationItem item = { argv[3], 0, NULL, 0 };
		AuthorizationRights rights = { 1, &item };
		AuthorizationItem envItem = { kAuthorizationEnvironmentPrompt, strlen(argv[5]), argv[5], 0 };
		AuthorizationEnvironment env = { 1, &envItem };
		AuthorizationFlags flags = kAuthorizationFlagExtendRights;
		if (strcmp(argv[4], "1") == 0) flags |= kAuthorizationFlagInteractionAllowed;
		st = AuthorizationCopyRights(ref, &rights, &env, flags, NULL);
		printf("copy_rights_status=%d\n", (int)st);
		AuthorizationItemSet *info = NULL;
		if (AuthorizationCopyInfo(ref, kAuthorizationEnvironmentUsername, &info) == errAuthorizationSuccess && info) {
			for (UInt32 i = 0; i < info->count; i++)
				printf("authenticated_user=%.*s\n", (int)info->items[i].valueLength, (char *)info->items[i].value);
			AuthorizationFreeItemSet(info);
		}
		fflush(stdout);
		return st == errAuthorizationSuccess ? 0 : 1;
	}
	return 2;
}
`

// Result codes from Security/AuthorizationTags.h and Authorization.h.
const (
	authzInteractionNotAllowed = -60007
	authzSuccess               = 0
)

type authzProbe struct {
	t   *testing.T
	dir string
	bin string
}

func newAuthzProbe(t *testing.T) *authzProbe {
	t.Helper()
	if os.Getenv(probeEnv) == "" {
		t.Skip("Presence probe is off; set KEYLATCH_PRESENCE_PROBE=1 to check Authorization Services from a background service.")
	}
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("Authorization Services probe needs a C compiler; install the Xcode command line tools.")
	}
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Skip("Authorization Services probe needs administrator rights without a password prompt; run it from an admin terminal after `sudo -v`.")
	}
	dir, err := os.MkdirTemp("/private/tmp", "keylatch-probe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the background job runs as another user and must reach the probe and its output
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
	return &authzProbe{t: t, dir: dir, bin: bin}
}

func sudo(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("sudo", append([]string{"-n"}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("sudo %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// defineRight installs the probe right with a built-in rule and removes it
// when the test ends.
func (p *authzProbe) defineRight(rule string) {
	p.t.Helper()
	sudo(p.t, "security", "authorizationdb", "write", probeRight, rule)
	p.t.Cleanup(func() { _ = exec.Command("sudo", "-n", "security", "authorizationdb", "remove", probeRight).Run() })
}

// startClient runs the user-session half: it creates and externalizes an
// authorization and keeps it alive until the returned stop function runs.
func (p *authzProbe) startClient(extra ...string) (form string, lines []string, stop func()) {
	p.t.Helper()
	cmd := exec.Command(p.bin, append([]string{"client"}, extra...)...)
	in, err := cmd.StdinPipe()
	if err != nil {
		p.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		p.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		p.t.Fatal(err)
	}
	stop = func() { _ = in.Close(); _ = cmd.Wait() }
	p.t.Cleanup(stop)
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		line := sc.Text()
		lines = append(lines, line)
		if v, ok := strings.CutPrefix(line, "form="); ok {
			return v, lines, stop
		}
	}
	p.t.Fatalf("the client half did not produce an authorization: %q", lines)
	return "", nil, stop
}

// runAsService runs the check half as a launchd daemon in the system domain
// under the given account: the context keylatchd runs in, with no login
// session. It returns what the daemon printed.
func (p *authzProbe) runAsService(account, form, interact, prompt string, wait time.Duration) []string {
	p.t.Helper()
	outFile := filepath.Join(p.dir, "service.out")
	if err := os.WriteFile(outFile, nil, 0o666); err != nil { //nolint:gosec // written by the service account
		p.t.Fatal(err)
	}
	args := []string{p.bin, "check", form, probeRight, interact, prompt}
	var argXML strings.Builder
	for _, a := range args {
		fmt.Fprintf(&argXML, "<string>%s</string>", a)
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>UserName</key><string>%s</string>
<key>ProgramArguments</key><array>%s</array>
<key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>%s</string>
<key>StandardErrorPath</key><string>%s</string>
</dict></plist>`, probeLabel, account, argXML.String(), outFile, outFile)
	src := filepath.Join(p.dir, "job.plist")
	if err := os.WriteFile(src, []byte(plist), 0o644); err != nil { //nolint:gosec // copied to a root-owned file below
		p.t.Fatal(err)
	}
	dst := "/Library/LaunchDaemons/" + probeLabel + ".plist"
	sudo(p.t, "install", "-m", "644", "-o", "root", "-g", "wheel", src, dst)
	p.t.Cleanup(func() {
		_ = exec.Command("sudo", "-n", "launchctl", "bootout", "system/"+probeLabel).Run()
		_ = exec.Command("sudo", "-n", "rm", "-f", dst).Run()
	})
	sudo(p.t, "launchctl", "bootstrap", "system", dst)

	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	for ctx.Err() == nil {
		b, _ := os.ReadFile(outFile) //nolint:gosec // probe output
		if strings.Contains(string(b), "copy_rights_status=") || strings.Contains(string(b), "internalize_status=") && !strings.Contains(string(b), "internalize_status=0") {
			return strings.Split(strings.TrimSpace(string(b)), "\n")
		}
		time.Sleep(500 * time.Millisecond)
	}
	b, _ := os.ReadFile(outFile) //nolint:gosec // probe output
	return strings.Split(strings.TrimSpace(string(b)), "\n")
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

// TestAuthzBackgroundServiceUsesUserAuthorization settles whether a service
// running as another, non-root account can internalize an authorization that
// the user's process externalized, and evaluate a right on it. With the
// built-in allow rule the evaluation must succeed; with the session-owner rule
// and no interaction it must report that interaction is needed (it must reach
// the dialog stage, not reject the authorization).
func TestAuthzBackgroundServiceUsesUserAuthorization(t *testing.T) {
	p := newAuthzProbe(t)
	form, clientLines, _ := p.startClient()
	t.Logf("user process: %s", strings.Join(clientLines, " | "))

	p.defineRight("allow")
	got := p.runAsService("nobody", form, "0", "keylatch probe", 30*time.Second)
	t.Logf("service, allow rule: %s", strings.Join(got, " | "))
	if v, _ := field(got, "internalize_status"); v != "0" {
		t.Fatalf("a non-root service could not use the user's authorization (internalize status %q): %v", v, got)
	}
	if v, _ := field(got, "copy_rights_status"); v != fmt.Sprint(authzSuccess) {
		t.Fatalf("a right with the allow rule was not granted to the service (status %q): %v", v, got)
	}

	sudo(t, "launchctl", "bootout", "system/"+probeLabel)
	p.defineRight("authenticate-session-owner")
	got = p.runAsService("nobody", form, "0", "keylatch probe", 30*time.Second)
	t.Logf("service, session-owner rule, no interaction: %s", strings.Join(got, " | "))
	if v, _ := field(got, "copy_rights_status"); v != fmt.Sprint(authzInteractionNotAllowed) {
		t.Fatalf("the session-owner right did not ask for interaction (status %q): %v", v, got)
	}
}

// TestAuthzPreAuthorizedRefIsVisibleWithoutInteraction settles the signal the
// root helper relies on to refuse a pre-authorized authorization: a process of
// the user answers the dialog itself and hands the granted authorization on; the
// service must then see the grant without any interaction (status 0), while a
// fresh authorization needs interaction (-60007). Run it by hand as a standard
// (non-admin) account, in the login session, and answer the dialog with that
// account's password: the right must be satisfiable by a standard user.
func TestAuthzPreAuthorizedRefIsVisibleWithoutInteraction(t *testing.T) {
	if os.Getenv(probeEnv) != "interactive" {
		t.Skip("The pre-authorized authorization probe is off; set KEYLATCH_PRESENCE_PROBE=interactive and run it in a login session.")
	}
	p := newAuthzProbe(t)
	p.defineRight("authenticate-session-owner")

	fresh, _, _ := p.startClient()
	got := p.runAsService("nobody", fresh, "0", "keylatch probe", 30*time.Second)
	if v, _ := field(got, "copy_rights_status"); v != fmt.Sprint(authzInteractionNotAllowed) {
		t.Fatalf("a fresh authorization was not reported as needing interaction (status %q): %v", v, got)
	}
	sudo(t, "launchctl", "bootout", "system/"+probeLabel)

	t.Log("Answer the dialog now: this process pre-authorizes its own authorization, as a hostile program would.")
	granted, lines, _ := p.startClient("preauth", probeRight)
	if v, _ := field(lines, "preauth_status"); v != fmt.Sprint(authzSuccess) {
		t.Fatalf("the dialog did not grant the right (status %q): %v", v, lines)
	}
	got = p.runAsService("nobody", granted, "0", "keylatch probe", 30*time.Second)
	if v, _ := field(got, "copy_rights_status"); v != fmt.Sprint(authzSuccess) {
		t.Fatalf("a pre-authorized authorization was not visible to the service without interaction (status %q): %v", v, got)
	}
}

// TestAuthzDialog shows the real dialog for a service-evaluated right. From the
// login session the dialog must appear in that session and a correct password
// (or Touch ID, where the Mac has it) must grant the right; the log line
// "authenticated_user" names who authenticated. From an SSH login, with no
// graphic session, the right must be refused without hanging.
func TestAuthzDialog(t *testing.T) {
	if os.Getenv(probeEnv) != "interactive" {
		t.Skip("The Authorization Services dialog probe is off; set KEYLATCH_PRESENCE_PROBE=interactive and run it where someone can answer the dialog.")
	}
	p := newAuthzProbe(t)
	form, clientLines, _ := p.startClient()
	t.Logf("user process: %s", strings.Join(clientLines, " | "))
	graphic, _ := field(clientLines, "graphic")

	p.defineRight("authenticate-session-owner")
	t.Log("A dialog should appear now if this is the login session: answer it with the password, then run again and try Touch ID if this Mac has it.")
	got := p.runAsService("nobody", form, "1", "keylatch probe: approve a test operation", 150*time.Second)
	t.Logf("service result: %s", strings.Join(got, " | "))
	status, _ := field(got, "copy_rights_status")
	if graphic != "1" {
		if status == "" || status == fmt.Sprint(authzSuccess) {
			t.Fatalf("with no graphic session the right was not refused (status %q): %v", status, got)
		}
		return
	}
	if status != fmt.Sprint(authzSuccess) {
		t.Fatalf("the dialog did not grant the right (status %q; cancelled or not shown): %v", status, got)
	}
}
