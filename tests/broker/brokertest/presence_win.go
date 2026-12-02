//go:build broker

package brokertest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// winAnswerDir is where a Windows test presence build's prompt program reads
// its answer: ProgramData\keylatch-ci-presence (winprompt's testAnswerDirName),
// and winAnswerFile the file in it.
func winAnswerDir() string { return filepath.Join(os.Getenv("ProgramData"), "keylatch-ci-presence") }

const winAnswerFile = "answer"

// winAnswer is the password the answer holds while a test has one in place.
var winAnswer string

// requireWindowsPresence answers the secure prompt with u's password for the
// rest of the calling test. The service still checks the password with
// LogonUserW against the requester's account, so only the requester's own
// password grants anything.
func (b *Broker) requireWindowsPresence(t *testing.T, u *User) {
	t.Helper()
	// A release broker shows the prompt to a person and never reads an answer,
	// so the answer works only against a test presence build.
	if st := b.Status(t); !strings.Contains(st.Daemon.Presence, "test presence build") {
		t.Fatalf("the installed broker's presence is %q: the broker CI must build keylatch and keylatchd with -tags keylatch_ci_presence", st.Daemon.Presence)
	}
	writeWinAnswer(t, u.Password)
	t.Cleanup(removeWinAnswer)
}

// writeWinAnswer puts password in place, in a directory that only SYSTEM and
// Administrators can read or change and that Administrators own; the file
// takes the directory's access list. The runner is elevated, so it creates
// and secures both itself.
func writeWinAnswer(t *testing.T, password string) {
	t.Helper()
	dir := winAnswerDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("create %s: %v", dir, err)
	}
	for _, args := range [][]string{
		{dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F"},
		{dir, "/setowner", "*S-1-5-32-544"},
	} {
		if res, err := priv("icacls", args...); err != nil || res.Code != 0 {
			t.Fatalf("secure %s: %v %s", dir, err, firstLine(res.Output()))
		}
	}
	answer := filepath.Join(dir, winAnswerFile)
	if err := os.WriteFile(answer, []byte(password), 0o600); err != nil {
		t.Fatalf("write the presence answer: %v", err)
	}
	if res, err := priv("icacls", answer, "/setowner", "*S-1-5-32-544"); err != nil || res.Code != 0 {
		t.Fatalf("secure %s: %v %s", answer, err, firstLine(res.Output()))
	}
	winAnswer = password
}

func removeWinAnswer() {
	winAnswer = ""
	_ = os.Remove(filepath.Join(winAnswerDir(), winAnswerFile))
}

// dropWindowsPresence takes the answer away for the rest of the calling test,
// so the prompt waits for a person, and puts it back when the test ends.
func (b *Broker) dropWindowsPresence(t *testing.T) {
	t.Helper()
	password := winAnswer
	if password == "" {
		return
	}
	removeWinAnswer()
	t.Cleanup(func() { writeWinAnswer(t, password) })
}
