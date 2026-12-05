package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunHelpListsTheMintScopeFlags(t *testing.T) {
	cmd := newRunCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	require.NoError(t, cmd.Usage())
	assert.Contains(t, out.String(), "--repo string")
	assert.Contains(t, out.String(), "--permission stringArray")
	assert.Contains(t, out.String(), "needs keylatchd")
}

func TestDaemonOnlyFlagsNameKeylatchd(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"--runtime", "gateway"}, ""},
		{[]string{"--repo", "example-org/app"}, "--repo scopes a token keylatchd mints"},
		{[]string{"--permission", "contents=read"}, "--permission scopes a token keylatchd mints"},
		{[]string{"--repo", "example-org/app", "--permission", "contents=read"}, "--repo and --permission scope"},
	} {
		cmd := newRunCmd()
		require.NoError(t, cmd.ParseFlags(tc.args))
		got := daemonOnlyFlags(cmd.Flags())
		if tc.want == "" {
			assert.Empty(t, got, "%v", tc.args)
			continue
		}
		assert.Contains(t, got, tc.want, "%v", tc.args)
		assert.Contains(t, got, "keylatchd serve", "the refusal says how to start the daemon")
		assert.False(t, strings.Contains(got, "unknown flag"))
	}
}
