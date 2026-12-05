package contained

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	userSID      = "S-1-5-21-1-2-3-1001"
	otherUserSID = "S-1-5-21-1-2-3-1002"
)

func isUser(sid string) bool { return strings.HasPrefix(sid, "S-1-5-21-") }

func validRequest(t *testing.T) sandboxRequest {
	t.Helper()
	dir := t.TempDir()
	return sandboxRequest{
		V: sandboxVersion, User: userSID, Container: "keylatch.contained.0123456789abcdef.0123456789ab",
		Stdin: 4, Stdout: 8, Stderr: 12, Caller: 16, Accepted: 1,
		Spec: Spec{Argv: []string{"cmd"}, Env: []string{"A=b"}, Project: dir, ProxyPort: 3128, ReadOnly: []string{filepath.Join(dir, "ro")}},
	}
}

func TestSandboxRequestAcceptsWhatTheBrokerSends(t *testing.T) {
	r := validRequest(t)
	require.NoError(t, r.check())
	r.Spec.Scan = scanPlan(t)
	require.NoError(t, r.check(), "and a scan of the project, which holds no value")
}

func TestSandboxRequestRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*sandboxRequest)
		want string
	}{
		"another protocol":        {func(r *sandboxRequest) { r.V = 2 }, "protocol version 2"},
		"a scan out of bounds":    {func(r *sandboxRequest) { r.Spec.Scan = scanPlan(t); r.Spec.Scan.MaxBytes = 1 << 30 }, "scan of the project"},
		"no command":              {func(r *sandboxRequest) { r.Spec.Argv = nil }, "command is required"},
		"an empty command":        {func(r *sandboxRequest) { r.Spec.Argv = []string{""} }, "command is required"},
		"a root the broker sets":  {func(r *sandboxRequest) { r.Spec.RootDir = r.Spec.Project }, "prepares the run's directories"},
		"an egress directory":     {func(r *sandboxRequest) { r.Spec.EgressDir = r.Spec.Project }, "prepares the run's directories"},
		"a terminal":              {func(r *sandboxRequest) { r.Spec.TTY = &Winsize{} }, "prepares the run's directories"},
		"decoy files":             {func(r *sandboxRequest) { r.Spec.Honey = []HoneyFile{{Path: "a"}} }, "prepares the run's directories"},
		"a name of the user's":    {func(r *sandboxRequest) { r.Container = "Administrators" }, "AppContainer name"},
		"no account":              {func(r *sandboxRequest) { r.User = "" }, "account the run is for"},
		"no output stream":        {func(r *sandboxRequest) { r.Stdout = 0 }, "three streams"},
		"no caller":               {func(r *sandboxRequest) { r.Caller = 0 }, "three streams"},
		"no connection time":      {func(r *sandboxRequest) { r.Accepted = 0 }, "three streams"},
		"a relative project":      {func(r *sandboxRequest) { r.Spec.Project = "p" }, "clean absolute"},
		"an unclean project":      {func(r *sandboxRequest) { r.Spec.Project += string(filepath.Separator) + ".." }, "clean absolute"},
		"a relative cache":        {func(r *sandboxRequest) { r.Spec.ReadOnly = []string{"cache"} }, "clean absolute"},
		"a relative directory":    {func(r *sandboxRequest) { r.Spec.Dir = "d" }, "clean absolute"},
		"a NUL in an argument":    {func(r *sandboxRequest) { r.Spec.Argv = []string{"a\x00b"} }, "NUL"},
		"a nameless variable":     {func(r *sandboxRequest) { r.Spec.Env = []string{"=x"} }, "malformed environment"},
		"a port out of range":     {func(r *sandboxRequest) { r.Spec.ConnectPorts = []int{70000} }, "out of range"},
		"no proxy port":           {func(r *sandboxRequest) { r.Spec.ProxyPort = 0 }, "out of range"},
		"a negative memory limit": {func(r *sandboxRequest) { r.Spec.Limits.MemoryBytes = -1 }, "cannot be negative"},
	} {
		t.Run(name, func(t *testing.T) {
			r := validRequest(t)
			tc.edit(&r)
			assert.ErrorContains(t, r.check(), tc.want)
		})
	}
}

func TestRefuseToken(t *testing.T) {
	ok := tokenFacts{User: userSID, Groups: []string{"S-1-1-0", "S-1-5-32-545"}, Integrity: mediumIntegrity}
	assert.Empty(t, refuseToken(ok, userSID, isUser))
	low := ok
	low.Integrity = 0x1000
	assert.Empty(t, refuseToken(low, userSID, isUser), "a token below medium is used as given")

	for name, tc := range map[string]struct {
		edit func(*tokenFacts)
		want string
	}{
		"another account":    {func(f *tokenFacts) { f.User = otherUserSID }, "not the one the broker verified"},
		"the system":         {func(f *tokenFacts) { f.User = "S-1-5-18" }, "not the one the broker verified"},
		"an elevated token":  {func(f *tokenFacts) { f.Elevated = true }, "elevated"},
		"an administrator":   {func(f *tokenFacts) { f.Groups = append(f.Groups, "S-1-5-32-544") }, "administrator"},
		"a service":          {func(f *tokenFacts) { f.Groups = append(f.Groups, "S-1-5-6") }, "service"},
		"the system group":   {func(f *tokenFacts) { f.Groups = append(f.Groups, "S-1-5-18") }, "administrator or a service"},
		"high integrity":     {func(f *tokenFacts) { f.Integrity = 0x3000 }, "above medium"},
		"an AppContainer":    {func(f *tokenFacts) { f.AppContainer = true }, "already in an AppContainer"},
		"a system integrity": {func(f *tokenFacts) { f.Integrity = 0x4000 }, "above medium"},
	} {
		t.Run(name, func(t *testing.T) {
			f := ok
			f.Groups = append([]string(nil), ok.Groups...)
			tc.edit(&f)
			assert.Contains(t, refuseToken(f, userSID, isUser), tc.want)
		})
	}
	t.Run("a built-in account is no user", func(t *testing.T) {
		assert.Contains(t, refuseToken(tokenFacts{User: "S-1-5-80-1-2", Integrity: mediumIntegrity}, "S-1-5-80-1-2", isUser), "only as a user account")
	})
}

func TestSandboxFrames(t *testing.T) {
	var buf bytes.Buffer
	exit := 3
	require.NoError(t, writeSandboxFrame(&buf, sandboxEvent{Exit: &exit}))
	require.NoError(t, writeSandboxFrame(&buf, sandboxControl{Signal: 9}))
	r := newSandboxReader(&buf)
	var ev sandboxEvent
	require.NoError(t, readSandboxFrame(r, &ev))
	require.NotNil(t, ev.Exit)
	assert.Equal(t, 3, *ev.Exit)
	var ctl sandboxControl
	require.NoError(t, readSandboxFrame(r, &ctl))
	assert.Equal(t, 9, ctl.Signal)
}

func TestSandboxFramesRefuseWhatIsMalformed(t *testing.T) {
	for name, in := range map[string]string{
		"an unknown field": `{"signal":1,"extra":2}` + "\n",
		"trailing data":    `{"signal":1} {"signal":2}` + "\n",
		"not JSON":         "signal\n",
		"too large":        `{"signal":1,"pad":"` + strings.Repeat("a", maxSandboxFrame) + `"}` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			var ctl sandboxControl
			assert.Error(t, readSandboxFrame(newSandboxReader(strings.NewReader(in)), &ctl))
		})
	}
	var ctl sandboxControl
	assert.Error(t, readSandboxFrame(newSandboxReader(strings.NewReader(`{"signal":1}`)), &ctl), "a frame ends with a line break")
}

func TestAdmissionBoundsRuns(t *testing.T) {
	var a admission
	var releases []func()
	for range maxSandboxRunsPerUser {
		release, why := a.admit(userSID)
		require.Empty(t, why)
		releases = append(releases, release)
	}
	_, why := a.admit(userSID)
	assert.Contains(t, why, "already has")
	release, why := a.admit(otherUserSID)
	require.Empty(t, why, "another account is not held up by the first")
	release()
	releases[0]()
	_, why = a.admit(userSID)
	assert.Empty(t, why, "a finished run frees its place")

	var all admission
	for i := range maxSandboxRuns {
		_, why := all.admit(userSID + string(rune('a'+i%26)) + string(rune('a'+i/26)))
		require.Empty(t, why)
	}
	_, why = all.admit("another")
	assert.Contains(t, why, "too many runs")
}
