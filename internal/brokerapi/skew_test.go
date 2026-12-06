package brokerapi_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/brokerapi"
)

func TestAcceptsSameMinorOnly(t *testing.T) {
	p := brokerapi.ProtocolVersion
	for name, tc := range map[string]struct {
		server, client string
		proto          int
		want           bool
	}{
		"same version":             {"0.1.2", "0.1.2", p, true},
		"client older patch":       {"0.1.5", "0.1.0", p, true},
		"client newer patch":       {"0.1.0", "0.1.9", p, true},
		"v prefix":                 {"v0.1.2", "0.1.4", p, true},
		"pseudo version":           {"0.1.10-0.20261016101500-0123456789ab", "0.1.2", p, true},
		"client newer minor":       {"0.1.2", "0.2.0", p, false},
		"client older minor":       {"0.2.0", "0.1.2", p, false},
		"other major":              {"1.1.0", "0.1.0", p, false},
		"other protocol":           {"0.1.2", "0.1.2", p + 1, false},
		"dev server":               {"0.0.0-devbuild", "0.2.0", p, true},
		"dev client":               {"0.1.2", "0.0.0-devbuild", p, true},
		"empty server":             {"", "0.2.0", p, true},
		"dev word":                 {"dev", "0.2.0", p, true},
		"dev still checks proto":   {"dev", "0.2.0", p + 1, false},
		"unversioned request":      {"0.1.2", "", 0, false},
		"no client version":        {"0.1.2", "", p, false},
		"no protocol":              {"0.1.2", "0.1.2", 0, false},
		"unversioned vs dev":       {"", "", 0, true},
		"unversioned vs devbuild":  {"0.0.0-devbuild", "", 0, true},
		"junk client version":      {"0.1.2", "zzz", p, false},
		"junk server version":      {"zzz", "0.1.2", p, false},
		"devbuild lookalike":       {"0.1.2", "0.0.0-2026-abc", p, false},
		"untagged go build server": {"0.0.0-20261205122218-bfd4560ef34d", "0.2.0", p, true},
		"untagged go build client": {"0.1.2", "0.0.0-20261205122218-bfd4560ef34d+dirty", p, true},
		"untagged unversioned":     {"0.0.0-20261205122218-bfd4560ef34d", "", 0, true},
		"pseudo lookalike":         {"0.1.2", "0.0.0-20261205122218-BFD4560EF34D", p, false},
	} {
		t.Run(name, func(t *testing.T) {
			skew, ok := brokerapi.Accepts(tc.server, tc.client, tc.proto)
			assert.Equal(t, tc.want, ok)
			assert.Equal(t, tc.server, skew.ServerVersion)
			assert.Equal(t, tc.client, skew.ClientVersion)
			assert.Equal(t, p, skew.ServerProto)
			assert.Equal(t, tc.proto, skew.ClientProto)
		})
	}
}

func TestSkewErrorSentences(t *testing.T) {
	skew := func(server, client string) brokerapi.Skew {
		return brokerapi.Skew{ServerVersion: server, ServerProto: 1, ClientVersion: client, ClientProto: 1}
	}
	cases := []struct {
		name string
		err  *brokerapi.SkewError
		want string
	}{
		{"older broker", &brokerapi.SkewError{Skew: skew("0.1.2", "0.2.0"), GOOS: "linux"},
			"the system broker is 0.1.2 and this CLI is 0.2.0: upgrade the broker with `sudo keylatch broker upgrade`"},
		{"older broker on windows", &brokerapi.SkewError{Skew: skew("0.1.2", "0.2.0"), GOOS: "windows"},
			"the system broker is 0.1.2 and this CLI is 0.2.0: upgrade the broker with `keylatch broker upgrade`, run from an elevated (administrator) terminal"},
		{"newer broker", &brokerapi.SkewError{Skew: skew("0.3.0", "0.2.0"), GOOS: "linux"},
			"the system broker is 0.3.0 and this CLI is 0.2.0: upgrade the CLI to match it"},
		{"older daemon", &brokerapi.SkewError{Skew: skew("0.1.2", "0.2.0"), Target: brokerapi.TargetDaemon},
			"keylatchd is 0.1.2 and this CLI is 0.2.0: restart keylatchd so it runs the same version as the CLI (stop it and start it again), or upgrade keylatchd"},
		{"newer daemon", &brokerapi.SkewError{Skew: skew("0.3.0", "0.2.0"), Target: brokerapi.TargetDaemon},
			"keylatchd is 0.3.0 and this CLI is 0.2.0: upgrade the CLI to match it"},
		{"unversioned client", &brokerapi.SkewError{Skew: brokerapi.Skew{ServerVersion: "0.1.2", ServerProto: 1}, GOOS: "linux"},
			"the system broker is 0.1.2 and this CLI is older and does not report its version: upgrade keylatch so the CLI matches it"},
		{"unknown broker", &brokerapi.SkewError{Skew: skew("", "0.2.0"), GOOS: "darwin"},
			"the system broker is unknown and this CLI is 0.2.0: upgrade the broker with `sudo keylatch broker upgrade`"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { assert.Equal(t, tc.want, tc.err.Error()) })
	}
}

func TestVersionFieldsTravelAndStayOutOfTheDigest(t *testing.T) {
	req := brokerapi.Request{Op: brokerapi.OpStatus, Proto: brokerapi.ProtocolVersion, ClientVersion: "0.1.0"}
	raw, err := json.Marshal(req)
	require.NoError(t, err)
	got, err := brokerapi.Decode(raw)
	require.NoError(t, err)
	assert.Equal(t, req, got)
	assert.Equal(t, brokerapi.Request{Op: brokerapi.OpStatus}.Digest(), req.Digest())
}

func TestOldServerSkew(t *testing.T) {
	assert.True(t, brokerapi.OldServerSkew(`brokerapi: bad request: json: unknown field "proto"`))
	assert.False(t, brokerapi.OldServerSkew(`brokerapi: bad request: malformed proof`))
}

func TestSkewSentenceCleansTheVersionText(t *testing.T) {
	err := &brokerapi.SkewError{Skew: brokerapi.Skew{
		ServerVersion: "0.1.2\x1b[31m\nforged line", ServerProto: 1,
		ClientVersion: strings.Repeat("9", 500), ClientProto: 1,
	}, GOOS: "linux"}
	msg := err.Error()
	assert.NotContains(t, msg, "\x1b")
	assert.NotContains(t, msg, "\n")
	assert.Less(t, len(msg), 400)
}
