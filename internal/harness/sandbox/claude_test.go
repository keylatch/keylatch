package sandbox_test

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/harness/sandbox"
)

func parse(t *testing.T, doc string) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(doc), &m))
	return m
}

func render(t *testing.T, m map[string]any) string {
	t.Helper()
	b, err := json.Marshal(m)
	require.NoError(t, err)
	return string(b)
}

var sockets = []string{"/run/user/1/keylatch/keylatchd.sock", "/run/keylatch/broker.sock"}

func TestHardenFromNothing(t *testing.T) {
	m := map[string]any{}
	changed, err := sandbox.HardenClaudeSettings(m, sockets)
	require.NoError(t, err)
	assert.True(t, changed)
	box := m["sandbox"].(map[string]any)
	assert.Equal(t, false, box["allowUnsandboxedCommands"])
	network := box["network"].(map[string]any)
	assert.Equal(t, true, network["allowLocalBinding"])
	assert.Equal(t, []any{sockets[0], sockets[1]}, network["allowUnixSockets"])
	if runtime.GOOS == "linux" {
		assert.Equal(t, true, network["allowAllUnixSockets"])
	} else {
		assert.NotContains(t, network, "allowAllUnixSockets")
	}

	again, err := sandbox.HardenClaudeSettings(m, sockets)
	require.NoError(t, err)
	assert.False(t, again, "a second merge changes nothing")
}

func TestHardenKeepsTheUsersSettingsAndRemovesOnlyKeylatchExclusions(t *testing.T) {
	m := parse(t, `{"model":"x","sandbox":{"enabled":true,"excludedCommands":["docker:*","keylatch run:*","${HOME}/.local/bin/keylatch run --action:*","git:*"],"allowUnsandboxedCommands":true,"network":{"allowUnixSockets":["/var/run/docker.sock"],"httpProxyPort":8080}}}`)
	changed, err := sandbox.HardenClaudeSettings(m, sockets[:1])
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, "x", m["model"])
	box := m["sandbox"].(map[string]any)
	assert.Equal(t, true, box["enabled"])
	assert.Equal(t, []any{"docker:*", "git:*"}, box["excludedCommands"])
	assert.Equal(t, false, box["allowUnsandboxedCommands"])
	network := box["network"].(map[string]any)
	assert.Equal(t, []any{"/var/run/docker.sock", sockets[0]}, network["allowUnixSockets"])
	assert.Equal(t, float64(8080), network["httpProxyPort"])
}

func TestHardenDropsAnEmptiedExclusionList(t *testing.T) {
	m := parse(t, `{"sandbox":{"excludedCommands":["keylatch:*"]}}`)
	_, err := sandbox.HardenClaudeSettings(m, nil)
	require.NoError(t, err)
	assert.JSONEq(t, `{"sandbox":{"enabled":true,"allowUnsandboxedCommands":false}}`, render(t, m), "no socket given: no network block")
}

func TestHardenRefusesWhatItCannotMerge(t *testing.T) {
	for name, doc := range map[string]string{
		"sandbox not an object":   `{"sandbox":[]}`,
		"excluded not an array":   `{"sandbox":{"excludedCommands":"keylatch"}}`,
		"excluded holds a number": `{"sandbox":{"excludedCommands":[1]}}`,
		"network not an object":   `{"sandbox":{"network":true}}`,
		"sockets not an array":    `{"sandbox":{"network":{"allowUnixSockets":{}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := sandbox.HardenClaudeSettings(parse(t, doc), sockets)
			require.Error(t, err)
		})
	}
}

func TestRemoveClaudeSockets(t *testing.T) {
	m := parse(t, `{"sandbox":{"allowUnsandboxedCommands":false,"network":{"allowLocalBinding":true,"allowUnixSockets":["/var/run/docker.sock","/run/keylatch/broker.sock"]}}}`)
	changed, err := sandbox.RemoveClaudeSockets(m, sockets)
	require.NoError(t, err)
	assert.True(t, changed)
	network := m["sandbox"].(map[string]any)["network"].(map[string]any)
	assert.Equal(t, []any{"/var/run/docker.sock"}, network["allowUnixSockets"])
	assert.Equal(t, false, m["sandbox"].(map[string]any)["allowUnsandboxedCommands"])
	if runtime.GOOS == "linux" {
		assert.Equal(t, false, network["allowAllUnixSockets"])
	}

	m = parse(t, `{"sandbox":{"network":{"allowUnixSockets":["/run/keylatch/broker.sock"]}}}`)
	changed, err = sandbox.RemoveClaudeSockets(m, sockets)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.NotContains(t, m["sandbox"].(map[string]any)["network"], "allowUnixSockets")
}

var stateDenies = []string{"~/.keylatch", "/home/u/.config/keylatch"}

func TestDenyStatePreservesAndExtends(t *testing.T) {
	m := parse(t, `{"permissions":{"deny":["Read(./secrets/**)"]},"sandbox":{"filesystem":{"denyRead":["~/.ssh","~/.keylatch"],"denyWrite":["~/src"]}}}`)
	added, _, err := sandbox.DenyStateRead(m, stateDenies, "linux", false)
	require.NoError(t, err)
	assert.Equal(t, []string{"/home/u/.config/keylatch"}, added.DenyRead, "an entry the user had is not claimed")
	assert.Equal(t, []string{"Read(~/.keylatch)", "Read(~/.keylatch/**)", "Read(//home/u/.config/keylatch)", "Read(//home/u/.config/keylatch/**)"}, added.Deny)
	assert.JSONEq(t, `{"permissions":{"deny":["Read(./secrets/**)","Read(~/.keylatch)","Read(~/.keylatch/**)","Read(//home/u/.config/keylatch)","Read(//home/u/.config/keylatch/**)"]},
		"sandbox":{"filesystem":{"denyRead":["~/.ssh","~/.keylatch","/home/u/.config/keylatch"],"denyWrite":["~/src"]}}}`, render(t, m))
	assert.NotContains(t, m["sandbox"], "enabled", "the sandbox stays off")
	again, _, err := sandbox.DenyStateRead(m, stateDenies, "linux", false)
	require.NoError(t, err)
	assert.True(t, again.Empty())
	for _, doc := range []string{`{"sandbox":{"filesystem":false}}`, `{"sandbox":{"filesystem":{"denyRead":[1]}}}`, `{"permissions":{"deny":3}}`} {
		_, _, err := sandbox.DenyStateRead(parse(t, doc), stateDenies, "linux", false)
		require.Error(t, err)
	}
}

func TestDenyStateFromNothingAndRemove(t *testing.T) {
	m := parse(t, `{"theme":"dark"}`)
	added, _, err := sandbox.DenyStateRead(m, stateDenies[:1], "linux", false)
	require.NoError(t, err)
	assert.JSONEq(t, `{"theme":"dark","permissions":{"deny":["Read(~/.keylatch)","Read(~/.keylatch/**)"]},"sandbox":{"filesystem":{"denyRead":["~/.keylatch"]}}}`, render(t, m))
	changed, err := sandbox.RemoveStateDenies(m, added)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.JSONEq(t, `{"theme":"dark"}`, render(t, m), "objects the merge created are dropped again")
	changed, err = sandbox.RemoveStateDenies(m, added)
	require.NoError(t, err)
	assert.False(t, changed)
}

func TestDenyStateTurnsFilesystemOnOnlyWithSandbox(t *testing.T) {
	m := parse(t, `{"sandbox":{"enabled":true,"filesystem":{"disabled":true}}}`)
	_, _, err := sandbox.DenyStateRead(m, stateDenies[:1], "linux", false)
	require.NoError(t, err)
	assert.Equal(t, false, m["sandbox"].(map[string]any)["filesystem"].(map[string]any)["disabled"])
}

func TestHardenAddsNoReadDenies(t *testing.T) {
	m := parse(t, `{}`)
	_, err := sandbox.HardenClaudeSettings(m, nil)
	require.NoError(t, err)
	assert.NotContains(t, m["sandbox"], "filesystem")
}

func TestReadDenyRulesPerOS(t *testing.T) {
	assert.Equal(t, []string{"Read(//c/Users/u/.keylatch)", "Read(//c/Users/u/.keylatch/**)", "Read(~/.config/x)", "Read(~/.config/x/**)"},
		sandbox.ReadDenyRules([]string{`C:\Users\u\.keylatch`, "~/.config/x"}, "windows"))
	assert.Equal(t, []string{"Read(//Users/u/Library/Keychains)", "Read(//Users/u/Library/Keychains/**)"},
		sandbox.ReadDenyRules([]string{"/Users/u/Library/Keychains/"}, "darwin"))
}

func TestRemoveClaudeSocketsWithNothingToRemove(t *testing.T) {
	for _, doc := range []string{`{}`, `{"sandbox":{}}`, `{"sandbox":{"network":{}}}`, `{"sandbox":{"network":{"allowUnixSockets":["/other"]}}}`} {
		changed, err := sandbox.RemoveClaudeSockets(parse(t, doc), sockets)
		require.NoError(t, err)
		assert.False(t, changed, doc)
	}
	_, err := sandbox.RemoveClaudeSockets(parse(t, `{"sandbox":{"network":{"allowUnixSockets":3}}}`), sockets)
	require.Error(t, err)
}

func TestDenyStateClaimIsNarrow(t *testing.T) {
	doc := `{"permissions":{"deny":["Read(~/.keylatch)"]},"sandbox":{"enabled":true,"filesystem":{"denyRead":["~/.keylatch","~/.ssh"]}}}`
	added, _, err := sandbox.DenyStateRead(parse(t, doc), []string{"~/.keylatch", "~/.config/keylatch"}, "linux", true)
	require.NoError(t, err)
	assert.Equal(t, []string{"~/.keylatch", "~/.config/keylatch"}, added.DenyRead)
	assert.Equal(t, 1, added.Adopted)
	assert.NotContains(t, added.Deny, "Read(~/.keylatch)", "permission rules are never claimed")

	off := strings.Replace(doc, `"enabled":true,`, "", 1)
	added, _, err = sandbox.DenyStateRead(parse(t, off), []string{"~/.keylatch"}, "linux", true)
	require.NoError(t, err)
	assert.Zero(t, added.Adopted, "nothing is claimed while the sandbox is off")
}
