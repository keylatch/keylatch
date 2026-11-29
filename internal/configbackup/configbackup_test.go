package configbackup

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// canaryValue returns a random value no configuration file holds by
// accident, built at run time so no source file carries it.
func canaryValue(t *testing.T, tag string) string {
	t.Helper()
	b := make([]byte, 12)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return "cbk-canary-" + tag + "-" + hex.EncodeToString(b)
}

// fakeInstall is a configuration directory with every allowlisted file and
// every file keylatch keeps that a backup must never hold.
type fakeInstall struct {
	dir    string
	layout Layout
	// excluded maps a never-included file (relative to dir) to its canary content.
	excluded map[string]string
}

const policyDoc = `{
  "schema_version": 2,
  "connection": "openrouter",
  "default": "deny",
  "max_ttl": "15m",
  "callers": {
    "agent": { "allow": true, "runtimes": ["gateway_typed"] },
    "human": { "allow": true },
    "host": "deny",
    "service": "deny"
  }
}
`

func write(t *testing.T, p, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
}

func newFakeInstall(t *testing.T) *fakeInstall {
	t.Helper()
	dir := t.TempDir()
	env := func(k string) string {
		if k == "KEYLATCH_CONFIG_DIR" {
			return dir
		}
		return ""
	}
	fi := &fakeInstall{dir: dir, layout: LayoutFor(env), excluded: map[string]string{}}

	write(t, filepath.Join(dir, "config.json"), `{
  "version": 1,
  "backend": "op",
  "default_namespace": "default",
  "allow_insecure_file_kek": true,
  "op": {"vault": "Keylatch", "bin": "", "service_account_token_ref": "op-sa"},
  "backends": {"op": {"credential_ref": "op-login", "allow_env_credentials": false}},
  "connections": {"github": {"mint": {"github_app": {"callers": ["agent"], "max_ttl": "10m"}}}},
  "gateway": {"endpoint": "http://127.0.0.1:7878", "mode": "local"}
}
`)
	write(t, filepath.Join(dir, "policy.json"), `{"rules": []}`+"\n")
	write(t, filepath.Join(dir, "policy.d", "openrouter.json"), policyDoc)
	write(t, filepath.Join(dir, "grants.json"), `[]`+"\n")
	write(t, filepath.Join(dir, "actors.json"), `{"actors": [{"name": "ci-bot"}]}`+"\n")
	write(t, filepath.Join(dir, "custom-secrets.json"), `{"secrets": [
  {"name": "acme", "hosts": ["api.acme.test"], "paths": ["/v1/"], "injection": {"kind": "header", "name": "Authorization", "format": "Bearer {value}"}, "ref_scheme": "op", "created_at": "2026-01-01T00:00:00Z",
   "proposed": {"name": "acme", "hosts": ["evil.test"], "paths": ["/"], "injection": {"kind": "header"}, "created_at": "2026-01-01T00:00:00Z"}, "new_value": true},
  {"name": "pending-one", "hosts": ["p.test"], "paths": ["/"], "injection": {"kind": "header"}, "created_at": "2026-01-01T00:00:00Z", "status": "pending"}
]}
`)
	write(t, filepath.Join(dir, "templates", "providers", "acme.yaml"), "name: acme\nhosts: [api.acme.test]\n")
	write(t, filepath.Join(dir, "gateway", "config.json"), `{"version": 1, "bind": "127.0.0.1:7878", "mode": "local"}`+"\n")

	for _, rel := range neverIncluded {
		v := canaryValue(t, "excluded")
		fi.excluded[rel] = v
		write(t, filepath.Join(dir, filepath.FromSlash(rel)), v+"\n")
	}
	return fi
}

// neverIncluded is every file keylatch keeps that a configuration backup
// must not hold: key material, vault access credentials, sessions, the
// audit log, secret values, and runtime state.
var neverIncluded = []string{
	// key material
	"keyring/keyring.json",
	"keyring/identity",
	"keyring/session-ticket.key",
	"vault/keyring/keyring.json",
	"gateway/signing.key",
	"gateway/signing.key.enc",
	"gateway/proxy-ca.key",
	"audit-salt",
	"audit-key.enc",
	"grant-accessor.key",
	"approver.json",
	// vault access credentials and sessions
	"backend-credentials/op-login.enc",
	"sessions/bw.session.enc",
	"sessions/bw.session",
	"gateway/proxy-token",
	"gateway-tokens.json",
	// the audit log
	"audit.log",
	"audit.log.1",
	// what a backend returns as a value (the file backend's own store)
	"vault/values/default/ai/openrouter/api_key/1",
	"vault/metadata/default/ai/openrouter/api_key.json",
	// runtime state and files outside the allowlist
	"key-operations.json",
	"approvals/apv_x.json",
	"daemon-state.json",
	"broker-adopted.json",
	"grants/abc.consumption.log",
	"gateway/gateway.pid",
	"gateway/gateway.log",
	"templates/community/other.yaml",
	"policy.d/.hidden.json",
	"policy.d/notes.txt",
	"config.json.bak.default",
}

func encodeAll(t *testing.T, files []File) []byte {
	t.Helper()
	b, err := Encode(files, "test", time.Unix(1700000000, 0))
	require.NoError(t, err)
	return b
}

func TestNeverIncluded(t *testing.T) {
	fi := newFakeInstall(t)
	files, err := Collect(fi.layout)
	require.NoError(t, err)
	archive := encodeAll(t, files)
	names := map[string]bool{}
	for _, f := range files {
		names[f.Name] = true
	}
	for _, rel := range neverIncluded {
		t.Run(rel, func(t *testing.T) {
			assert.False(t, names[rel], "%s must not be in a backup", rel)
			assert.False(t, bytes.Contains(archive, []byte(fi.excluded[rel])), "the content of %s leaked into the archive", rel)
		})
	}
}

func TestCollectHoldsTheAllowlist(t *testing.T) {
	fi := newFakeInstall(t)
	files, err := Collect(fi.layout)
	require.NoError(t, err)
	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}
	assert.ElementsMatch(t, []string{
		"config.json", "policy.json", "policy.d/openrouter.json", "grants.json", "custom-secrets.json",
		"templates/providers/acme.yaml", "gateway/config.json", "actors.json",
	}, names)
}

func fileNamed(files []File, name string) []byte {
	for _, f := range files {
		if f.Name == name {
			return f.Data
		}
	}
	return nil
}

func TestConfigLosesCredentialReferences(t *testing.T) {
	fi := newFakeInstall(t)
	files, err := Collect(fi.layout)
	require.NoError(t, err)
	cfg := string(fileNamed(files, SlotConfig))
	for _, gone := range []string{"credential_ref", "service_account_token_ref", "allow_insecure_file_kek", "op-login", "op-sa"} {
		assert.NotContains(t, cfg, gone)
	}
	for _, kept := range []string{`"allow_env_credentials"`, `"github_app"`, `"Keylatch"`, `"endpoint"`} {
		assert.Contains(t, cfg, kept)
	}
}

func TestMergeConfigKeepsThisMachinesReferences(t *testing.T) {
	incoming, err := sanitizeConfig([]byte(`{"backend":"op","backends":{"op":{"credential_ref":"old"}},"op":{"vault":"V"}}`))
	require.NoError(t, err)
	merged, err := mergeConfig(incoming, []byte(`{"backend":"bw","allow_insecure_file_kek":true,"backends":{"op":{"credential_ref":"here"},"vault":{"credential_ref":"v"}},"op":{"service_account_token_ref":"sa"}}`))
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(merged, &got))
	assert.Equal(t, "op", got["backend"])
	assert.Equal(t, true, got["allow_insecure_file_kek"])
	assert.Equal(t, map[string]any{"op": map[string]any{"credential_ref": "here"}, "vault": map[string]any{"credential_ref": "v"}}, got["backends"])
	assert.Equal(t, map[string]any{"vault": "V", "service_account_token_ref": "sa"}, got["op"])

	same, err := mergeConfig(incoming, nil)
	require.NoError(t, err)
	assert.Equal(t, incoming, same)
	same, err = mergeConfig(incoming, []byte(`{"backend":"bw"}`))
	require.NoError(t, err)
	assert.Equal(t, incoming, same)
	same, err = mergeConfig(incoming, []byte(`not json`))
	require.NoError(t, err)
	assert.Equal(t, incoming, same)
}

func TestCustomSecretsLosePendingProposals(t *testing.T) {
	fi := newFakeInstall(t)
	files, err := Collect(fi.layout)
	require.NoError(t, err)
	cs := string(fileNamed(files, SlotCustomSecrets))
	assert.Contains(t, cs, `"acme"`)
	assert.Contains(t, cs, `"api.acme.test"`)
	for _, gone := range []string{"pending-one", "evil.test", "proposed", "new_value"} {
		assert.NotContains(t, cs, gone)
	}
	_, err = sanitizeCustomSecrets([]byte(`{"secrets":["x"]}`))
	assert.Error(t, err)
	_, err = sanitizeCustomSecrets([]byte(`[]`))
	assert.Error(t, err)
}

func TestScanRefusesSecrets(t *testing.T) {
	ok := File{Name: "actors.json", Data: []byte(`{"actors":[{"name":"ci"}]}`)}
	require.NoError(t, Scan([]File{ok}, nil))

	cases := map[string]struct {
		data  string
		known [][]byte
		kind  string
	}{
		"credential format": {data: "line one\n{\"note\": \"sk-" + strings.Repeat("a", 24) + "\"}\n", kind: "credential"},
		"github token":      {data: "ghp_" + strings.Repeat("b", 30), kind: "credential"},
		"canary":            {data: `{"x":"klc-canary-openai-0123456789abcdef"}`, kind: "canary"},
		"backend value":     {data: "a\nb\nprefix-VALUE-READ-BACK-suffix", known: [][]byte{[]byte("VALUE-READ-BACK")}, kind: "backend value"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := Scan([]File{ok, {Name: "config.json", Data: []byte(tc.data)}}, tc.known)
			var se *ScanError
			require.ErrorAs(t, err, &se)
			require.Len(t, se.Findings, 1)
			assert.Equal(t, "config.json", se.Findings[0].File)
			assert.Equal(t, tc.kind, se.Findings[0].Kind)
			assert.NotContains(t, err.Error(), tc.data, "a finding must never quote the value")
		})
	}
	t.Run("multi-line value", func(t *testing.T) {
		v := []byte("BEGIN\nmiddle-of-key\nEND")
		err := Scan([]File{{Name: "grants.json", Data: append([]byte("x\n"), v...)}}, [][]byte{v})
		var se *ScanError
		require.ErrorAs(t, err, &se)
		assert.Equal(t, 2, se.Findings[0].Line)
	})
	t.Run("short known values are ignored", func(t *testing.T) {
		assert.NoError(t, Scan([]File{{Name: "a", Data: []byte(`{"enabled": true}`)}}, [][]byte{[]byte("true"), nil}))
	})
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	fi := newFakeInstall(t)
	files, err := Collect(fi.layout)
	require.NoError(t, err)
	a, err := Decode(bytes.NewReader(encodeAll(t, files)))
	require.NoError(t, err)
	assert.Equal(t, FormatVersion, a.Manifest.FormatVersion)
	assert.Equal(t, "test", a.Manifest.KeylatchVersion)
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	assert.Equal(t, files, a.Files)
	for _, mf := range a.Manifest.Files {
		assert.Len(t, mf.SHA256, 64)
	}
}

func TestWriteFileMode0600AndNoOverwrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b.tar")
	require.NoError(t, WriteFile(p, []byte("x")))
	info, err := os.Stat(p)
	require.NoError(t, err)
	if os.PathSeparator == '/' {
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	assert.ErrorIs(t, WriteFile(p, []byte("y")), fs.ErrExist)
	got, _ := os.ReadFile(p)
	assert.Equal(t, "x", string(got))
	assert.Error(t, WriteFile(filepath.Join(t.TempDir(), "missing", "b.tar"), []byte("x")))
}

func TestEncodeRefusesUnlistedAndDuplicateNames(t *testing.T) {
	_, err := Encode([]File{{Name: "keyring/keyring.json"}}, "v", time.Now())
	assert.ErrorIs(t, err, ErrFormat)
	_, err = Encode([]File{{Name: "actors.json"}, {Name: "actors.json"}}, "v", time.Now())
	assert.ErrorIs(t, err, ErrFormat)
}

// rawEntry is one tar entry for a hand-built archive.
type rawEntry struct {
	name     string
	data     []byte
	typeflag byte
	link     string
}

func rawTar(t *testing.T, entries ...rawEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Mode: 0o600, Typeflag: tf, Linkname: e.link}
		if tf == tar.TypeReg {
			h.Size = int64(len(e.data))
		}
		require.NoError(t, tw.WriteHeader(h))
		if tf == tar.TypeReg {
			_, err := tw.Write(e.data)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func manifestFor(t *testing.T, version int, files ...File) []byte {
	t.Helper()
	m := Manifest{Format: FormatName, FormatVersion: version, KeylatchVersion: "v", CreatedAt: "now"}
	for _, f := range files {
		m.Files = append(m.Files, ManifestFile{Name: f.Name, Size: int64(len(f.Data)), SHA256: digest(f.Data)})
	}
	b, err := json.Marshal(m)
	require.NoError(t, err)
	return b
}

func TestDecodeRefuses(t *testing.T) {
	actors := File{Name: "actors.json", Data: []byte(`{"actors":[]}`)}
	good := manifestFor(t, FormatVersion, actors)
	cases := map[string]struct {
		archive []byte
		want    error
		msg     string
	}{
		"old value archive":      {archive: rawTar(t, rawEntry{name: "keylatch-backup/header.json", data: []byte(`{"version":1,"argon2id":{}}`)}, rawEntry{name: "keylatch-backup/default_ai_x", data: []byte("sealed")}), want: ErrValueArchive},
		"unknown version":        {archive: rawTar(t, rawEntry{name: ManifestName, data: manifestFor(t, 2, actors)}, rawEntry{name: "actors.json", data: actors.Data}), want: ErrFormat, msg: "format version 2"},
		"other format":           {archive: rawTar(t, rawEntry{name: ManifestName, data: []byte(`{"format":"x","format_version":1}`)}), want: ErrFormat, msg: "manifest format"},
		"unknown manifest field": {archive: rawTar(t, rawEntry{name: ManifestName, data: []byte(`{"format":"keylatch-config-backup","format_version":1,"extra":1}`)}), want: ErrFormat, msg: "unreadable manifest"},
		"no manifest":            {archive: rawTar(t), want: ErrFormat, msg: "has no manifest"},
		"manifest not first":     {archive: rawTar(t, rawEntry{name: "actors.json", data: actors.Data}, rawEntry{name: ManifestName, data: good}), want: ErrFormat, msg: "first entry"},
		"hash mismatch":          {archive: rawTar(t, rawEntry{name: ManifestName, data: good}, rawEntry{name: "actors.json", data: []byte(`{"actors":["x"]}`)}), want: ErrFormat, msg: "SHA-256"},
		"traversal":              {archive: rawTar(t, rawEntry{name: ManifestName, data: good}, rawEntry{name: "../actors.json", data: actors.Data}), want: ErrFormat, msg: "clean relative path"},
		"traversal in dir":       {archive: rawTar(t, rawEntry{name: ManifestName, data: good}, rawEntry{name: "policy.d/../../x.json", data: actors.Data}), want: ErrFormat, msg: "clean relative path"},
		"absolute":               {archive: rawTar(t, rawEntry{name: ManifestName, data: good}, rawEntry{name: "/etc/actors.json", data: actors.Data}), want: ErrFormat, msg: "clean relative path"},
		"outside allowlist":      {archive: rawTar(t, rawEntry{name: ManifestName, data: good}, rawEntry{name: "keyring/keyring.json", data: actors.Data}), want: ErrFormat, msg: "may hold"},
		"dot-dot in a file name": {archive: rawTar(t, rawEntry{name: ManifestName, data: good}, rawEntry{name: "templates/providers/a..yaml", data: actors.Data}), want: ErrFormat, msg: "clean relative path"},
		"nested in dir slot":     {archive: rawTar(t, rawEntry{name: ManifestName, data: good}, rawEntry{name: "policy.d/sub/x.json", data: actors.Data}), want: ErrFormat, msg: "may hold"},
		"symlink":                {archive: rawTar(t, rawEntry{name: ManifestName, data: good}, rawEntry{name: "actors.json", typeflag: tar.TypeSymlink, link: "/etc/passwd"}), want: ErrFormat, msg: "regular file"},
		"duplicate":              {archive: rawTar(t, rawEntry{name: ManifestName, data: good}, rawEntry{name: "actors.json", data: actors.Data}, rawEntry{name: "actors.json", data: actors.Data}), want: ErrFormat, msg: "duplicate"},
		"unlisted file":          {archive: rawTar(t, rawEntry{name: ManifestName, data: good}, rawEntry{name: "actors.json", data: actors.Data}, rawEntry{name: "grants.json", data: []byte(`[]`)}), want: ErrFormat, msg: "not listed"},
		"listed but missing":     {archive: rawTar(t, rawEntry{name: ManifestName, data: good}), want: ErrFormat, msg: "does not hold"},
		"listed twice":           {archive: rawTar(t, rawEntry{name: ManifestName, data: manifestFor(t, 1, actors, actors)}, rawEntry{name: "actors.json", data: actors.Data}), want: ErrFormat, msg: "twice"},
		"not a tar":              {archive: []byte("definitely not a tar archive, but long enough to read a header from it............................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................"), want: ErrFormat},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(bytes.NewReader(tc.archive))
			require.Error(t, err)
			assert.True(t, errors.Is(err, tc.want), "err = %v", err)
			assert.Contains(t, err.Error(), tc.msg)
		})
	}
}

// snapshot returns every file under dir with its content.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	}))
	return out
}

// wipeConfig removes every allowlisted file, keeping everything else (the
// bootstrap keyring among it).
func wipeConfig(t *testing.T, l Layout) {
	t.Helper()
	for _, s := range slots {
		require.NoError(t, os.RemoveAll(l.Paths[s.Name]))
	}
}

func TestRestoreRoundTrip(t *testing.T) {
	fi := newFakeInstall(t)
	files, err := Collect(fi.layout)
	require.NoError(t, err)
	a, err := Decode(bytes.NewReader(encodeAll(t, files)))
	require.NoError(t, err)

	wipeConfig(t, fi.layout)
	keyringBefore, err := os.ReadFile(filepath.Join(fi.dir, "keyring", "keyring.json"))
	require.NoError(t, err)

	plan, err := PlanRestore(a, fi.layout)
	require.NoError(t, err)
	assert.True(t, plan.Pending())
	assert.Equal(t, len(files), plan.Counts()[ChangeAdd])
	require.NoError(t, plan.Apply())

	after, err := Collect(fi.layout)
	require.NoError(t, err)
	assertSameConfig(t, files, after)
	keyringAfter, err := os.ReadFile(filepath.Join(fi.dir, "keyring", "keyring.json"))
	require.NoError(t, err)
	assert.Equal(t, keyringBefore, keyringAfter)

	// Restoring again changes nothing.
	again, err := PlanRestore(a, fi.layout)
	require.NoError(t, err)
	assert.False(t, again.Pending(), "%+v", again.Changes)
}

// assertSameConfig compares two collections: byte-identical, or equal JSON
// for policy documents, which the policy store re-marshals.
func assertSameConfig(t *testing.T, want, got []File) {
	t.Helper()
	require.Len(t, got, len(want))
	g := map[string][]byte{}
	for _, f := range got {
		g[f.Name] = f.Data
	}
	for _, f := range want {
		if bytes.Equal(f.Data, g[f.Name]) {
			continue
		}
		var a, b any
		require.NoError(t, json.Unmarshal(f.Data, &a), f.Name)
		require.NoError(t, json.Unmarshal(g[f.Name], &b), f.Name)
		assert.Equal(t, a, b, f.Name)
	}
}

func TestRestoreReplacesDirectorySlotsAndShowsDiff(t *testing.T) {
	fi := newFakeInstall(t)
	files, err := Collect(fi.layout)
	require.NoError(t, err)
	a, err := Decode(bytes.NewReader(encodeAll(t, files)))
	require.NoError(t, err)

	write(t, filepath.Join(fi.dir, "templates", "providers", "extra.yaml"), "name: extra\n")
	write(t, filepath.Join(fi.dir, "policy.d", "anthropic.json"), strings.Replace(policyDoc, "openrouter", "anthropic", 1))
	write(t, filepath.Join(fi.dir, "actors.json"), `{"actors": [{"name": "someone-else"}]}`+"\n")

	plan, err := PlanRestore(a, fi.layout)
	require.NoError(t, err)
	kinds := map[string]Change{}
	for _, c := range plan.Changes {
		kinds[c.Name] = c
	}
	assert.Equal(t, ChangeRemove, kinds["templates/providers/extra.yaml"].Kind)
	assert.Equal(t, ChangeRemove, kinds["policy.d/anthropic.json"].Kind)
	assert.Equal(t, ChangeSame, kinds["policy.d/openrouter.json"].Kind)
	assert.Equal(t, ChangeUpdate, kinds["actors.json"].Kind)
	assert.Contains(t, kinds["actors.json"].Diff, `- {"actors": [{"name": "someone-else"}]}`)
	assert.Contains(t, kinds["actors.json"].Diff, `+ {"actors": [{"name": "ci-bot"}]}`)
	require.NoError(t, plan.Apply())

	_, err = os.Stat(filepath.Join(fi.dir, "templates", "providers", "extra.yaml"))
	assert.ErrorIs(t, err, fs.ErrNotExist)
	_, err = os.Stat(filepath.Join(fi.dir, "policy.d", "anthropic.json"))
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

func TestPlanRestoreWritesNothingOnBadContent(t *testing.T) {
	cases := map[string]File{
		"invalid policy":       {Name: "policy.d/openrouter.json", Data: []byte(`{"schema_version": 2}`)},
		"policy in wrong file": {Name: "policy.d/other.json", Data: []byte(policyDoc)},
		"config not an object": {Name: "config.json", Data: []byte(`[1]`)},
		"grants not json":      {Name: "grants.json", Data: []byte(`nope`)},
		"grants a scalar":      {Name: "grants.json", Data: []byte(`1`)},
		"secret in content":    {Name: "actors.json", Data: []byte(`{"n":"klc-canary-openai-0123456789abcdef"}`)},
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			fi := newFakeInstall(t)
			before := snapshot(t, fi.dir)
			a := &Archive{Manifest: Manifest{FormatVersion: FormatVersion}, Files: []File{{Name: "actors.json", Data: []byte(`{"actors":[]}`)}, bad}}
			_, err := PlanRestore(a, fi.layout)
			require.Error(t, err)
			assert.Equal(t, before, snapshot(t, fi.dir))
		})
	}
}

func TestApplyStagingFailureWritesNothing(t *testing.T) {
	fi := newFakeInstall(t)
	files, err := Collect(fi.layout)
	require.NoError(t, err)
	a, err := Decode(bytes.NewReader(encodeAll(t, files)))
	require.NoError(t, err)
	write(t, filepath.Join(fi.dir, "actors.json"), `{"actors": []}`+"\n")
	plan, err := PlanRestore(a, fi.layout)
	require.NoError(t, err)
	// A target whose directory cannot be created makes staging fail.
	blocker := filepath.Join(fi.dir, "blocker")
	write(t, blocker, "file, not a directory\n")
	plan.writes[filepath.Join(blocker, "x.json")] = []byte("{}")
	before := snapshot(t, fi.dir)
	require.Error(t, plan.Apply())
	assert.Equal(t, before, snapshot(t, fi.dir))
}

func TestDiskPathStaysInsideItsSlot(t *testing.T) {
	root := t.TempDir()
	l := Layout{Paths: map[string]string{SlotTemplatesDir: filepath.Join(root, "templates", "providers"), SlotActors: filepath.Join(root, "actors.json")}}
	got, err := l.diskPath("templates/providers/acme.yaml")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(root, "templates", "providers", "acme.yaml"), got)
	got, err = l.diskPath("actors.json")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(root, "actors.json"), got)
	for _, bad := range []string{"templates/providers/..", "templates/providers/a..yaml", "templates/providers/../x.yaml", "templates/providers/.x.yaml"} {
		_, err := l.diskPath(bad)
		assert.ErrorIs(t, err, ErrFormat, bad)
	}
	assert.False(t, validDirEntry("a..yaml", []string{".yaml"}))
	assert.Error(t, checkName("actors..json"))
}

func TestAllowlistDescribesEverySlot(t *testing.T) {
	list := Allowlist()
	require.Len(t, list, len(slots))
	for _, s := range list {
		assert.NotEmpty(t, s.What, s.Name)
	}
	_, err := (Layout{Paths: map[string]string{}}).diskPath("actors.json")
	assert.Error(t, err)
	_, err = (Layout{Paths: map[string]string{}}).diskPath("nope")
	assert.ErrorIs(t, err, ErrFormat)
}

func TestCollectRefusesOddFiles(t *testing.T) {
	fi := newFakeInstall(t)
	require.NoError(t, os.Remove(filepath.Join(fi.dir, "actors.json")))
	require.NoError(t, os.Mkdir(filepath.Join(fi.dir, "actors.json"), 0o700))
	_, err := Collect(fi.layout)
	assert.ErrorContains(t, err, "not a regular file")

	fi = newFakeInstall(t)
	write(t, filepath.Join(fi.dir, "config.json"), "not json")
	_, err = Collect(fi.layout)
	assert.ErrorContains(t, err, "config.json")

	fi = newFakeInstall(t)
	big := bytes.Repeat([]byte("a"), maxFileSize+1)
	require.NoError(t, os.WriteFile(filepath.Join(fi.dir, "grants.json"), big, 0o600))
	_, err = Collect(fi.layout)
	assert.ErrorContains(t, err, "larger than")
}

func TestReadFile(t *testing.T) {
	_, err := ReadFile(filepath.Join(t.TempDir(), "missing.tar"))
	assert.ErrorIs(t, err, fs.ErrNotExist)
	p := filepath.Join(t.TempDir(), "a.tar")
	require.NoError(t, WriteFile(p, encodeAll(t, nil)))
	a, err := ReadFile(p)
	require.NoError(t, err)
	assert.Empty(t, a.Files)
}

func TestLineDiff(t *testing.T) {
	assert.Equal(t, []string{"+ a", "+ b"}, lineDiff(nil, []byte("a\nb\n")))
	assert.Equal(t, []string{"- b", "+ c"}, lineDiff([]byte("a\nb\n"), []byte("a\nc\n")))
	big := bytes.Repeat([]byte("x\n"), maxDiffLines+1)
	assert.Equal(t, []string{"~ 2001 lines -> 1 lines"}, lineDiff(big, []byte("y")))
}
