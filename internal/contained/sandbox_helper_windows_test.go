package contained

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"github.com/keylatch/keylatch/internal/winsec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/winpipe"
)

func ownToken(t *testing.T) windows.Token {
	t.Helper()
	var tok windows.Token
	require.NoError(t, windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok))
	t.Cleanup(func() { _ = tok.Close() })
	return tok
}

// lastPipe is the name connectedPipe gave its pipe, which a helper under test
// takes as the broker's own.
var lastPipe string

// connectedPipe returns the server's and the client's end of a pipe this
// process opened to itself.
func connectedPipe(t *testing.T) (server, client *winpipe.Conn) {
	t.Helper()
	base := fmt.Sprintf(`keylatch-contained-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	lastPipe = base
	name := `\\.\pipe\` + base
	l, err := winpipe.Listen(name, "D:(A;;GA;;;WD)")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	accepted := make(chan *winpipe.Conn, 1)
	go func() {
		c, _ := l.Accept()
		accepted <- c
	}()
	client, err = winpipe.Dial(name, 5*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server = <-accepted
	require.NotNil(t, server)
	t.Cleanup(func() { _ = server.Close() })
	// The server names its client only after reading from the pipe.
	_, err = client.Write([]byte("x"))
	require.NoError(t, err)
	var b [1]byte
	_, err = server.Read(b[:])
	require.NoError(t, err)
	return server, client
}

func TestReadTokenFactsOfTheTestProcess(t *testing.T) {
	tok := ownToken(t)
	facts, err := readTokenFacts(tok)
	require.NoError(t, err)
	user, err := tok.GetTokenUser()
	require.NoError(t, err)
	assert.Equal(t, user.User.Sid.String(), facts.User)
	assert.Contains(t, []uint32{0x1000, mediumIntegrity, 0x3000, 0x4000}, facts.Integrity)
	assert.False(t, facts.AppContainer)
	assert.Equal(t, tok.IsElevated(), facts.Elevated)
	// The runner is an elevated administrator: its token is no token to run as.
	if facts.Elevated {
		assert.NotEmpty(t, refuseToken(facts, facts.User, func(string) bool { return true }))
	}
}

func TestCallerTokenIsThePipeClientsToken(t *testing.T) {
	server, _ := connectedPipe(t)
	tok, facts, err := callerToken(server.Handle(), server.Accepted())
	require.NoError(t, err)
	defer func() { _ = tok.Close() }()
	self, err := ownToken(t).GetTokenUser()
	require.NoError(t, err)
	assert.Equal(t, self.User.Sid.String(), facts.User)
	got, err := tok.GetTokenUser()
	require.NoError(t, err)
	assert.True(t, got.User.Sid.Equals(self.User.Sid))
	// A primary token is what a process is started with.
	var typ, n uint32
	require.NoError(t, windows.GetTokenInformation(tok, windows.TokenType, (*byte)(unsafe.Pointer(&typ)), 4, &n))
	assert.Equal(t, uint32(windows.TokenPrimary), typ)
}

func TestCallerTokenRefusesAProcessCreatedAfterTheConnection(t *testing.T) {
	server, _ := connectedPipe(t)
	_, _, err := callerToken(server.Handle(), 1)
	assert.ErrorContains(t, err, "not the one that connected")
}

func TestDuplicateFromTakesOnlyPipes(t *testing.T) {
	server, _ := connectedPipe(t)
	var got windows.Handle
	require.NoError(t, duplicateFrom(windows.CurrentProcess(), uint64(server.Handle()), true, &got))
	assert.NotZero(t, got)
	_ = windows.CloseHandle(got)

	f, err := os.Create(filepath.Join(t.TempDir(), "file"))
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	got = 0
	assert.ErrorContains(t, duplicateFrom(windows.CurrentProcess(), uint64(f.Fd()), true, &got), "not a pipe")
	assert.Zero(t, got)
	assert.Error(t, duplicateFrom(windows.CurrentProcess(), 0xfffc, true, &got), "a value that is no handle")
}

func TestUserPathsResolveAsTheOwner(t *testing.T) {
	project := t.TempDir()
	sd, err := winsec.GetNamedSecurityInfo(project, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	require.NoError(t, err)
	owner, _, err := sd.Owner()
	require.NoError(t, err)
	env := []string{`PATH=` + filepath.Join(os.Getenv("SystemRoot"), "System32")}
	profile := t.TempDir()
	caches := ToolchainCaches(profile)
	require.NoError(t, os.MkdirAll(caches[0], 0o700))
	spec := Spec{Argv: []string{"cmd"}, Env: env, Project: project, ReadOnly: []string{caches[0], caches[1]}}

	got, target, held, err := userPaths(account{user: owner, profile: profile}, spec)
	require.NoError(t, err)
	for _, d := range held {
		defer d.Close()
	}
	real, err := filepath.EvalSymlinks(project)
	require.NoError(t, err)
	realCache, err := filepath.EvalSymlinks(caches[0])
	require.NoError(t, err)
	assert.Equal(t, real, got.Project)
	assert.Equal(t, real, got.Dir)
	assert.Equal(t, []string{realCache}, got.ReadOnly, "a cache that is not there is left out")
	assert.Len(t, held, 2, "the project and the cache are held open for the grants")
	assert.True(t, filepath.IsAbs(target))

	other, err := windows.StringToSid("S-1-1-0")
	require.NoError(t, err)
	_, _, _, err = userPaths(account{user: other, profile: profile}, spec)
	assert.ErrorContains(t, err, "not owned by you")

	root := spec
	root.Project = filepath.VolumeName(project) + `\`
	_, _, _, err = userPaths(account{user: owner, profile: profile}, root)
	assert.ErrorContains(t, err, "cannot be the project")

	file := filepath.Join(project, "f")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	notDir := spec
	notDir.Project = file
	_, _, _, err = userPaths(account{user: owner, profile: profile}, notDir)
	assert.ErrorContains(t, err, "not a directory")

	notCache := spec
	notCache.ReadOnly = []string{project}
	_, _, _, err = userPaths(account{user: owner, profile: profile}, notCache)
	assert.ErrorContains(t, err, "not one of the toolchain caches")

	missing := spec
	missing.Argv = []string{"keylatch-no-such-program"}
	_, _, _, err = userPaths(account{user: owner, profile: profile}, missing)
	assert.ErrorContains(t, err, "not found on the sandbox PATH")
}

func TestAccountDoRunsAsTheProcessWithoutAToken(t *testing.T) {
	ran := false
	require.NoError(t, account{}.do(func() error { ran = true; return nil }))
	assert.True(t, ran)
	assert.ErrorContains(t, account{}.do(func() error { return os.ErrInvalid }), "invalid argument")
}

func TestAccountDoActsAsTheTokenAndReverts(t *testing.T) {
	// The same thread is checked before and after.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tok := ownToken(t)
	var prim windows.Token
	require.NoError(t, windows.DuplicateTokenEx(tok, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &prim))
	defer func() { _ = prim.Close() }()
	self, err := tok.GetTokenUser()
	require.NoError(t, err)
	err = account{token: prim, user: self.User.Sid}.do(func() error {
		var thread windows.Token
		if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &thread); err != nil {
			return err
		}
		return thread.Close()
	})
	require.NoError(t, err, "the thread held the account's token while f ran")
	assert.Error(t, windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, new(windows.Token)), "the thread gave the token back")
}

func TestContainerSIDFollowsTheName(t *testing.T) {
	a, err := deriveAppContainerSID("keylatch.contained.0123456789abcdef.0123456789ab")
	require.NoError(t, err)
	b, err := deriveAppContainerSID("keylatch.contained.0123456789abcdef.0123456789ab")
	require.NoError(t, err)
	c, err := deriveAppContainerSID("keylatch.contained.0123456789abcdef.ba9876543210")
	require.NoError(t, err)
	assert.True(t, a.Equals(b))
	assert.False(t, a.Equals(c))
}

// serveOnce runs the helper on one connection of a pipe of its own and returns
// the client's end. This process plays the broker: its handles are the ones the
// request names.
func serveOnce(t *testing.T, h *SandboxHelper) *winpipe.Conn {
	t.Helper()
	name := fmt.Sprintf(`\\.\pipe\keylatch-sandbox-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	l, err := winpipe.Listen(name, "D:(A;;GA;;;WD)")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		if c, err := l.Accept(); err == nil {
			h.Serve(c)
		}
	}()
	c, err := winpipe.Dial(name, 5*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func requestFromThisProcess(t *testing.T) sandboxRequest {
	t.Helper()
	user, _ := connectedPipe(t)
	self, err := user.ClientSID()
	require.NoError(t, err)
	var ends [3]*os.File
	for i := range ends {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
		ends[i] = r
	}
	return sandboxRequest{
		V: sandboxVersion, User: self, Container: "keylatch.contained.0123456789abcdef.0123456789ab",
		Stdin: uint64(ends[0].Fd()), Stdout: uint64(ends[1].Fd()), Stderr: uint64(ends[2].Fd()),
		Caller: uint64(user.Handle()), Accepted: user.Accepted(),
		Spec: Spec{Argv: []string{"cmd"}, Env: []string{"PATH=" + filepath.Join(os.Getenv("SystemRoot"), "System32")}, Project: t.TempDir(), ProxyPort: 3128},
	}
}

func answerTo(t *testing.T, c *winpipe.Conn, req sandboxRequest) (sandboxEvent, error) {
	t.Helper()
	require.NoError(t, writeSandboxFrame(c, req))
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var ev sandboxEvent
	err := readSandboxFrame(newSandboxReader(c), &ev)
	return ev, err
}

func TestServeSaysWhyItRefuses(t *testing.T) {
	user, err := ownToken(t).GetTokenUser()
	require.NoError(t, err)
	self := user.User.Sid.String()
	always := func(string) bool { return true }

	t.Run("a request that is not a start request", func(t *testing.T) {
		req := requestFromThisProcess(t)
		req.Container = "Administrators"
		ev, err := answerTo(t, serveOnce(t, &SandboxHelper{Service: self, IsUser: always, BrokerPipe: lastPipe}), req)
		require.NoError(t, err)
		assert.Contains(t, ev.Error, "refused the request")
		assert.False(t, ev.Started)
	})

	t.Run("a connection that is not the broker's service", func(t *testing.T) {
		req := requestFromThisProcess(t)
		_, err := answerTo(t, serveOnce(t, &SandboxHelper{Service: "S-1-5-18", IsUser: always}), req)
		assert.Error(t, err, "the helper answers nothing to another account")
	})

	t.Run("a pipe that is not the broker's", func(t *testing.T) {
		req := requestFromThisProcess(t)
		ev, err := answerTo(t, serveOnce(t, &SandboxHelper{Service: self, IsUser: always}), req)
		require.NoError(t, err)
		assert.Contains(t, ev.Error, "not the broker's pipe")
	})

	t.Run("an account that is not a user", func(t *testing.T) {
		req := requestFromThisProcess(t)
		ev, err := answerTo(t, serveOnce(t, &SandboxHelper{Service: self, IsUser: func(string) bool { return false }, BrokerPipe: lastPipe}), req)
		require.NoError(t, err)
		assert.Contains(t, ev.Error, "only as a user account")
	})

	t.Run("an account the broker did not verify", func(t *testing.T) {
		req := requestFromThisProcess(t)
		req.User = "S-1-5-21-1-2-3-4"
		ev, err := answerTo(t, serveOnce(t, &SandboxHelper{Service: self, IsUser: always, BrokerPipe: lastPipe}), req)
		require.NoError(t, err)
		assert.Contains(t, ev.Error, "not the one the broker verified")
	})

	t.Run("a stream that is not a pipe", func(t *testing.T) {
		req := requestFromThisProcess(t)
		f, err := os.Create(filepath.Join(t.TempDir(), "f"))
		require.NoError(t, err)
		defer func() { _ = f.Close() }()
		req.Stdout = uint64(f.Fd())
		ev, err := answerTo(t, serveOnce(t, &SandboxHelper{Service: self, IsUser: always, BrokerPipe: lastPipe}), req)
		require.NoError(t, err)
		assert.Contains(t, ev.Error, "not a pipe")
	})

	t.Run("an elevated caller", func(t *testing.T) {
		if !ownToken(t).IsElevated() {
			t.Skip("the test process is not elevated")
		}
		req := requestFromThisProcess(t)
		ev, err := answerTo(t, serveOnce(t, &SandboxHelper{Service: self, IsUser: always, BrokerPipe: lastPipe}), req)
		require.NoError(t, err)
		assert.Contains(t, ev.Error, "elevated")
	})
}

// A token from another session is moved to the helper's, and one already there
// is left alone.
func TestSessionToSetFollowsTheHelper(t *testing.T) {
	session, change := sessionToSet(2, 0)
	assert.True(t, change)
	assert.Equal(t, uint32(0), session)
	_, change = sessionToSet(0, 0)
	assert.False(t, change)
}
