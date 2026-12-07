package session

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/registry"
)

func testLookup(p string) (registry.ConnectionTemplate, error) {
	slot := func(field, host string) registry.Slot {
		return registry.Slot{Field: field, In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: []string{host}}
	}
	mk := func(provider string, hosts []string, slots []registry.Slot, fields ...registry.SecretField) registry.ConnectionTemplate {
		return registry.ConnectionTemplate{Provider: provider, Hosts: hosts, Slots: slots, SecretFields: fields}
	}
	switch p {
	case "alpha":
		return mk("alpha", []string{"api.alpha.test"}, []registry.Slot{slot("token", "api.alpha.test")},
			registry.SecretField{Name: "token", EnvVar: "ALPHA_TOKEN"}, registry.SecretField{Name: "bare"}), nil
	case "beta":
		return mk("beta", []string{"*.alpha.test"}, []registry.Slot{slot("token", "*.alpha.test")}, registry.SecretField{Name: "token", EnvVar: "BETA_TOKEN"}), nil
	case "gamma":
		return mk("gamma", []string{"api.gamma.test"}, []registry.Slot{slot("token", "api.gamma.test"), slot("bare", "api.gamma.test")},
			registry.SecretField{Name: "token", EnvVar: "G"}, registry.SecretField{Name: "bare"}), nil
	case "plain":
		return registry.ConnectionTemplate{Provider: "plain"}, nil
	}
	return registry.ConnectionTemplate{}, os.ErrNotExist
}

func writePolicy(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestLoadPolicyDefaultsAndJSON(t *testing.T) {
	o := LoadOptions{Lookup: testLookup}
	p, err := LoadPolicy(writePolicy(t, "version: 1\nallow: [registry.npmjs.org, registry.npmjs.org, '*.cdn.example.com:8443']\n"), o)
	require.NoError(t, err)
	assert.Equal(t, DefaultTTL, p.TTL)
	assert.Equal(t, DefaultMaxSubstitutions, p.MaxSubstitutions)
	assert.Equal(t, []string{"registry.npmjs.org", "*.cdn.example.com:8443"}, p.Allow)

	p, err = LoadPolicy(writePolicy(t, `{"version":1,"ttl":"90m","max_substitutions":10,"allow":["a.example.com"]}`), o)
	require.NoError(t, err)
	assert.Equal(t, 90*time.Minute, p.TTL)
	assert.Equal(t, 10, p.MaxSubstitutions)
}

func TestLoadPolicyRejections(t *testing.T) {
	credDir := t.TempDir()
	cases := map[string]string{
		"empty file":          "",
		"unknown key":         "version: 1\nallow: []\nallow_private: [10.0.0.0/8]\n",
		"wrong version":       "version: 2\n",
		"missing version":     "allow: [a.example.com]\n",
		"two documents":       "version: 1\n---\nversion: 1\n",
		"bad pattern":         "version: 1\nallow: ['a b.example.com']\n",
		"bare wildcard":       "version: 1\nallow: ['*']\n",
		"public suffix":       "version: 1\nallow: ['*.com']\n",
		"empty entry":         "version: 1\nallow: ['']\n",
		"ttl above max":       "version: 1\nttl: 9h\n",
		"ttl below min":       "version: 1\nttl: 10s\n",
		"negative cap":        "version: 1\nmax_substitutions: -1\n",
		"no provider":         "version: 1\ncredentials: [{fields: {token: x}}]\n",
		"unknown provider":    "version: 1\ncredentials: [{provider: nope, fields: {token: /x}}]\n",
		"no bindings":         "version: 1\ncredentials: [{provider: plain, fields: {token: /x}}]\n",
		"no fields":           "version: 1\ncredentials: [{provider: alpha}]\n",
		"unknown field":       "version: 1\ncredentials: [{provider: alpha, fields: {nope: /x}}]\n",
		"field w/o env var":   "version: 1\ncredentials: [{provider: gamma, fields: {bare: /x}}]\n",
		"duplicate provider":  "version: 1\ncredentials: [{provider: alpha, fields: {token: /x}}, {provider: alpha, fields: {token: /y}}]\n",
		"unlisted bound host": "version: 1\nallow: [other.test]\ncredentials: [{provider: alpha, fields: {token: /x}}]\n",
		"overlapping hosts":   "version: 1\nallow: [api.alpha.test, '*.alpha.test']\ncredentials: [{provider: alpha, fields: {token: /x}}, {provider: beta, fields: {token: /y}}]\n",
		"empty credential":    "version: 1\ncredentials: [{provider: alpha, fields: {token: ''}}]\n",
		"escaping credential": "version: 1\ncredentials: [{provider: alpha, fields: {token: ../x}}]\n",
		"not a mapping":       "- 1\n",
	}
	for name, body := range cases {
		_, err := LoadPolicy(writePolicy(t, body), LoadOptions{Lookup: testLookup, CredentialsDir: credDir})
		assert.Error(t, err, name)
	}
	_, err := LoadPolicy(filepath.Join(t.TempDir(), "missing.yaml"), LoadOptions{})
	assert.Error(t, err)
	_, err = LoadPolicy(writePolicy(t, "version: 1\n"+strings.Repeat("#", maxPolicyFile)), LoadOptions{})
	assert.ErrorContains(t, err, "larger than 1 MiB")

	_, err = LoadPolicy(writePolicy(t, "version: 1\ncredentials: [{provider: alpha, fields: {token: rel}}]\n"), LoadOptions{Lookup: testLookup})
	assert.ErrorContains(t, err, "credentials directory")
}

func TestLoadPolicyResolvesCredentialPaths(t *testing.T) {
	dir := t.TempDir()
	p, err := LoadPolicy(writePolicy(t, "version: 1\nallow: [api.alpha.test, api.gamma.test]\ncredentials:\n  - {provider: alpha, fields: {token: sub/tok}}\n  - {provider: gamma, fields: {token: /abs/../abs/tok}}\n"),
		LoadOptions{Lookup: testLookup, CredentialsDir: dir})
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, "sub", "tok"), p.Credentials[0].Fields["token"])
	assert.Equal(t, filepath.Clean("/abs/tok"), p.Credentials[1].Fields["token"])
}

func TestHostsOverlap(t *testing.T) {
	assert.True(t, hostsOverlap([]string{"api.a.test"}, []string{"api.a.test:443"}))
	assert.True(t, hostsOverlap([]string{"*.a.test"}, []string{"api.a.test"}))
	assert.True(t, hostsOverlap([]string{"api.a.test"}, []string{"*.a.test"}))
	assert.False(t, hostsOverlap([]string{"api.a.test"}, []string{"api.a.test:8443"}))
	assert.False(t, hostsOverlap([]string{"api.a.test"}, []string{"api.b.test"}))
}

func TestFileCredentialReadsEveryTimeAndRefusesLooseFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tok")
	require.NoError(t, os.WriteFile(path, []byte("first\n"), 0o600))
	c := &fileCredential{files: map[string]string{"token": path}}
	require.NoError(t, c.check())
	v, err := c.Value(context.Background(), "token")
	require.NoError(t, err)
	assert.Equal(t, "first", string(v))
	require.NoError(t, os.WriteFile(path, []byte("  second \r\n"), 0o600))
	v, err = c.Value(context.Background(), "token")
	require.NoError(t, err)
	assert.Equal(t, "second", string(v), "a rotated file takes effect")
	c.Close()

	_, err = c.Value(context.Background(), "other")
	assert.Error(t, err)

	empty := filepath.Join(dir, "empty")
	require.NoError(t, os.WriteFile(empty, []byte("\n"), 0o600))
	_, err = (&fileCredential{files: map[string]string{"t": empty}}).Value(context.Background(), "t")
	assert.ErrorContains(t, err, "empty")

	big := filepath.Join(dir, "big")
	require.NoError(t, os.WriteFile(big, []byte(strings.Repeat("a", maxCredentialFile+1)), 0o600))
	_, err = (&fileCredential{files: map[string]string{"t": big}}).Value(context.Background(), "t")
	assert.ErrorContains(t, err, "larger")

	_, err = (&fileCredential{files: map[string]string{"t": dir}}).Value(context.Background(), "t")
	assert.ErrorContains(t, err, "regular file")
	assert.Error(t, (&fileCredential{files: map[string]string{"t": filepath.Join(dir, "none")}}).check())

	if runtime.GOOS != "windows" {
		loose := filepath.Join(dir, "loose")
		require.NoError(t, os.WriteFile(loose, []byte("x"), 0o644)) //nolint:gosec // the test needs a readable file
		require.NoError(t, os.Chmod(loose, 0o644))                  //nolint:gosec // see above
		cl := &fileCredential{files: map[string]string{"t": loose}}
		assert.ErrorContains(t, cl.check(), "readable by group or others")
		_, err = cl.Value(context.Background(), "t")
		assert.Error(t, err)
	}
}

func TestResolveCredentialPath(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name, file string
		want       string
		wantErr    string
	}{
		{name: "inside", file: "sub/tok", want: filepath.Join(dir, "sub", "tok")},
		{name: "inner dots stay inside", file: "a/../tok", want: filepath.Join(dir, "tok")},
		{name: "parent", file: "../tok", wantErr: "inside"},
		{name: "deep parent", file: "a/../../tok", wantErr: "inside"},
		{name: "bare parent", file: "..", wantErr: "inside"},
		{name: "rooted", file: "/abs/../abs/tok", want: filepath.Clean("/abs/tok")},
		{name: "empty", file: " ", wantErr: "empty"},
	}
	if runtime.GOOS == "windows" {
		cases = append(cases, []struct {
			name, file string
			want       string
			wantErr    string
		}{
			{name: "backslash parent", file: `..\tok`, wantErr: "inside"},
			{name: "backslash inner parent", file: `a\..\..\tok`, wantErr: "inside"},
			{name: "drive absolute", file: `C:\creds\tok`, want: `C:\creds\tok`},
			{name: "drive relative", file: `C:tok`, wantErr: "drive"},
			{name: "drive relative parent", file: `C:..\tok`, wantErr: "drive"},
			{name: "unc", file: `\\host\share\tok`, want: `\\host\share\tok`},
			{name: "reserved device name", file: `NUL`, wantErr: "inside"},
		}...)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveCredentialPath(tc.file, dir)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	_, err := resolveCredentialPath("tok", "")
	assert.ErrorContains(t, err, "credentials directory")
}
