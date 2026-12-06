//go:build windows

package brokerd

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/winprompt"
)

func TestApplyWindowsFillsInWhatIsUnset(t *testing.T) {
	o := Options{StateRoot: filepath.Join(t.TempDir(), "keylatch")}
	called := false
	err := o.applyWindows(&fakeStore{}, func(a *AccountMap) func(control.Conn) (*Identity, error) {
		called = a != nil
		return func(control.Conn) (*Identity, error) { return nil, ErrUnsupported }
	})
	if err != nil || !called {
		t.Fatalf("apply = %v (identify built: %v)", err, called)
	}
	wp, ok := o.Presence.(*WindowsPresence)
	if o.Root == nil || o.Identify == nil || !ok {
		t.Fatalf("options = %+v", o)
	}
	if dir := wp.Hello.Keys.Dir; !strings.HasSuffix(filepath.ToSlash(dir), WindowsAdminDirName+"/presence") {
		t.Fatalf("presence keys in %s", dir)
	}
	corrupt := Options{StateRoot: t.TempDir()}
	if err := writeFileForTest(filepath.Join(corrupt.StateRoot, "accounts.json"), "{"); err != nil {
		t.Fatal(err)
	}
	if err := corrupt.applyWindows(&fakeStore{}, nil); err == nil {
		t.Fatal("a corrupt account map was accepted")
	}
}

// windowsRig is a WindowsPresence whose secure prompt is a fake helper.
type windowsRig struct {
	w      *WindowsPresence
	asker  *fakeAsker
	uid    uint32
	hello  *rsa.PrivateKey
	keyDir string
}

func newWindowsRig(t *testing.T) *windowsRig {
	t.Helper()
	accounts, err := OpenAccounts(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	const sid = "S-1-5-21-1-2-3-1001"
	uid, _ := accounts.UID(sid)
	asker := &fakeAsker{pw: "right"}
	keyDir := t.TempDir()
	rig := &windowsRig{asker: asker, uid: uid, keyDir: keyDir}
	rig.w = &WindowsPresence{
		Prompt: &PromptPresence{
			Check: &PasswordCheck{
				Accounts: accounts,
				Resolve:  func(string) (string, string, error) { return "alice", "PC", nil },
				Logon:    func(string, string, []byte) (string, error) { return sid, nil },
			},
			Client: &PromptClient{Dial: func(ctx context.Context) (net.Conn, error) {
				client, server := net.Pipe()
				go servePromptConn(ctx, server, func() (string, error) { return serviceSID, nil }, serviceSID, asker, nil)
				return client, nil
			}},
		},
		Hello: &HelloPresence{Keys: DirKeys{Dir: keyDir, NameOf: accounts.SID}},
	}
	return rig
}

func (r *windowsRig) enrollHello(t *testing.T) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	r.hello = key
	if err := r.w.Hello.Keys.Enroll(r.uid, pemOf(t, &key.PublicKey)); err != nil {
		t.Fatal(err)
	}
}

func (r *windowsRig) helloAnswer(t *testing.T, action, digest string) []byte {
	t.Helper()
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Unix()
	sum := sha256.Sum256(presence.HelloMessage(nonce, at, action, digest))
	sig, err := rsa.SignPKCS1v15(rand.Reader, r.hello, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	b := append([]byte{2}, nonce...)
	b = binary.BigEndian.AppendUint64(b, uint64(at))
	return append(b, sig...)
}

func TestWindowsPresenceAsksThePasswordOnTheSystemPrompt(t *testing.T) {
	r := newWindowsRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := Subject{UID: r.uid, Session: 2, Exe: `C:\tool.exe`}
	if err := r.w.Verify(ctx, s, "secret.delete", "Requested by C:\\tool.exe (pid 4)\nDelete a secret"); err != nil {
		t.Fatal(err)
	}
	if r.asker.got.Session != 2 || r.asker.got.Account != `PC\alice` || !strings.HasPrefix(r.asker.got.Text, "Requested by ") {
		t.Fatalf("the helper was asked %+v", r.asker.got)
	}
	if got := r.w.AnswerKind(s); got != "system-password-prompt" {
		t.Fatalf("answer kind = %q", got)
	}
}

func TestWindowsPresenceRefusesWithoutAnInteractiveSession(t *testing.T) {
	r := newWindowsRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := r.w.Verify(ctx, Subject{UID: r.uid, Session: 0}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("session 0 = %v", err)
	}
	r.asker.err = winprompt.ErrNoSession
	if err := r.w.Verify(ctx, Subject{UID: r.uid, Session: 2}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("no secure desktop = %v", err)
	}
}

func TestWindowsPresenceNeverTakesAPasswordFromTheRequest(t *testing.T) {
	r := newWindowsRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// What an old client, or a program phishing the person, would send.
	for _, answer := range [][]byte{{1, 5, 'a', 'l', 'i', 'c', 'e', 0, 0, 2, 'p', 'w'}, {0x7f, 1}} {
		if err := r.w.Verify(ctx, Subject{UID: r.uid, Session: 2, Answer: answer}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("answer %v: %v", answer, err)
		}
	}
	if r.asker.asks != 0 {
		t.Fatal("a prompt was shown for a request that carried a password")
	}
}

func TestWindowsPresenceRequiresHelloOnceAKeyIsEnrolled(t *testing.T) {
	r := newWindowsRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r.enrollHello(t)

	if err := r.w.Verify(ctx, Subject{UID: r.uid, Session: 2}, "a", "b"); !errors.Is(err, ErrHelloRequired) {
		t.Fatalf("no answer with a Hello key enrolled = %v", err)
	}
	if r.asker.asks != 0 {
		t.Fatal("the password prompt was shown for an account that requires Windows Hello")
	}
	s := Subject{UID: r.uid, Session: 2, Digest: "abc123", Answer: r.helloAnswer(t, "secret.delete", "abc123")}
	if err := r.w.Verify(ctx, s, "secret.delete", "ignored"); err != nil {
		t.Fatalf("a valid Hello answer: %v", err)
	}
	if got := r.w.AnswerKind(Subject{Answer: r.helloAnswer(t, "x", "y")}); got != "hello" {
		t.Fatalf("answer kind = %q", got)
	}
	// Hello with no enrolled key is unavailable, so the client asks again with
	// nothing to send.
	other := newWindowsRig(t)
	hello := append([]byte{2}, make([]byte, 64)...)
	if err := other.w.Verify(ctx, Subject{UID: other.uid, Session: 2, Answer: hello}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("a Hello answer without an enrolled key: %v", err)
	}
}
