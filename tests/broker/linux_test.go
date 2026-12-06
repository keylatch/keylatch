//go:build broker && linux

package broker_test

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// These tests drive the installed broker on Linux: it serves the placeholder
// and adapter runtimes, and the real value never reaches a process of the user.
// Adopt needs a presence proof, which RequirePresence provides through a
// polkit rule.

const keylatchBin = "/usr/bin/keylatch"

// scanProcs reads, as root, the environment, command line, maps and readable
// memory of every process owned by uid except the test process. It prints one
// "HIT pid where needle" line per needle found and one "ERR pid where errno"
// line for anything it could not read, so an unreadable process is a failure
// and never a silent pass.
const scanProcs = `
import errno, os, re, sys
uid, skip = int(sys.argv[1]), sys.argv[2]
needles = [n.encode() for n in sys.argv[3:]]
out = []
gone = (errno.ENOENT, errno.ESRCH)
def scan(pid, where, data):
    for n in needles:
        if n in data:
            out.append('HIT %s %s %s' % (pid, where, n.decode()))
            who(pid)
named = set()
def who(pid):
    if pid in named:
        return
    named.add(pid)
    try:
        cmd = open('/proc/%s/cmdline' % pid, 'rb').read().replace(b'\0', b' ').decode(errors='replace').strip()
        parent = open('/proc/%s/stat' % pid).read().rsplit(')', 1)[1].split()[1]
    except OSError:
        cmd, parent = '?', '?'
    out.append('WHO %s parent=%s %s' % (pid, parent, cmd[:200]))
def fail(pid, where, e):
    if e.errno not in gone:
        out.append('ERR %s %s %s' % (pid, where, errno.errorcode.get(e.errno, e.errno)))
for pid in os.listdir('/proc'):
    if not pid.isdigit() or pid == skip:
        continue
    try:
        if os.stat('/proc/' + pid).st_uid != uid:
            continue
    except OSError:
        continue
    for f in ('environ', 'cmdline'):
        try:
            scan(pid, f, open('/proc/%s/%s' % (pid, f), 'rb').read())
        except OSError as e:
            fail(pid, f, e)
    try:
        maps = open('/proc/%s/maps' % pid).read().splitlines()
        mem = open('/proc/%s/mem' % pid, 'rb', 0)
    except OSError as e:
        fail(pid, 'open', e)
        continue
    scan(pid, 'maps', '\n'.join(maps).encode())
    for line in maps:
        m = re.match(r'([0-9a-f]+)-([0-9a-f]+) (\S+)', line)
        if not m or m.group(3)[0] != 'r' or 'vvar' in line or 'vsyscall' in line:
            continue
        pos, end, tail = int(m.group(1), 16), int(m.group(2), 16), b''
        try:
            mem.seek(pos)
            while pos < end:
                chunk = mem.read(min(1 << 20, end - pos))
                if not chunk:
                    break
                scan(pid, 'mem', tail + chunk)
                tail, pos = chunk[-256:], pos + len(chunk)
        except OSError as e:
            if e.errno != errno.EIO:
                fail(pid, 'mem', e)
        except (ValueError, OverflowError):
            pass
print('\n'.join(out))
`

// memProbe reads one byte at a mapped address of a process. Run as root with no
// address it picks the first writable mapping and prints "ADDR <hex>" and
// "mem=OK"; run as the user with that address it prints the outcome of reading
// maps, environ and the address through /proc/<pid>/mem.
const memProbe = `
import errno, re, sys
pid = sys.argv[1]
def result(f):
    try:
        f()
        return 'OK'
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
if len(sys.argv) > 2:
    addr = int(sys.argv[2], 16)
else:
    addr = None
    for line in open('/proc/%s/maps' % pid):
        m = re.match(r'([0-9a-f]+)-[0-9a-f]+ rw', line)
        if m:
            addr = int(m.group(1), 16)
            break
    print('ADDR %x' % addr)
def maps():
    open('/proc/%s/maps' % pid).read()
def environ():
    open('/proc/%s/environ' % pid, 'rb').read(1)
def mem():
    f = open('/proc/%s/mem' % pid, 'rb', 0)
    f.seek(addr)
    f.read(1)
print('maps=' + result(maps))
print('environ=' + result(environ))
print('mem=' + result(mem))
`

// npmFixture adopts an in-user npm connection holding value, with a policy that
// lets a process outside any agent scope use it at the placeholder runtime.
func npmFixture(t *testing.T, b *brokertest.Broker, value string) {
	t.Helper()
	b.RequirePresence(t)
	// SeedUserStore writes the isolated file-backend config the CLI reads.
	b.SeedUserStore(t, "seed-value-not-used")
	cfgDir := ""
	for _, kv := range b.UserEnv {
		if v, ok := strings.CutPrefix(kv, "KEYLATCH_CONFIG_DIR="); ok {
			cfgDir = v
		}
	}
	if cfgDir == "" {
		t.Fatal("the user environment has no KEYLATCH_CONFIG_DIR")
	}
	write := func(path, body string) {
		if res := b.AsUser(t, "sh", "-c", `mkdir -p "$(dirname "$2")" && printf '%s\n' "$1" > "$2" && chmod 600 "$2"`, "sh", body, path); res.Code != 0 {
			t.Fatalf("write %s: %s", path, res.Output())
		}
	}
	if res := b.AsUserBeforeBroker(t, []string{"NPM_TOKEN=" + value}, keylatchBin, "connection", "add", "npm", "--non-interactive", "--no-test", "--from-env"); res.Code != 0 {
		t.Fatalf("connect npm exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}
	write(cfgDir+"/policy.d/npm.json", `{"schema_version":2,"connection":"npm","default":"deny","callers":{"host":{"allow":true,"runtimes":["placeholder"]},"human":{"allow":true},"agent":"deny","service":"deny"}}`)
	if res := b.Adopt(t); res.Code != 0 {
		t.Fatalf("broker adopt exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}
}

// substitutedToRegistry returns the audit entry, among the latest, that
// records the swap proxy putting the npm credential into a request to
// registry.npmjs.org, or "" when there is none.
func substitutedToRegistry(t *testing.T, b *brokertest.Broker) string {
	t.Helper()
	res := b.AsUser(t, keylatchBin, "audit", "tail", "-n", "50", "--json")
	if res.Code != 0 {
		t.Fatalf("keylatch audit tail exited %d:\n%s", res.Code, res.Output())
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		var e struct {
			Action string         `json:"action"`
			Extra  map[string]any `json:"extra"`
		}
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		if e.Action == "proxy.substituted" && e.Extra["host"] == "registry.npmjs.org" && e.Extra["provider"] == "npm" {
			return line
		}
	}
	return ""
}

var proxyPort = regexp.MustCompile(`127\.0\.0\.1:(\d+)`)

// TestPlatformsLinuxPlaceholder selects the placeholder runtime through the
// installed broker, with the swap proxy on a per-run port.
func TestPlatformsLinuxPlaceholder(t *testing.T) {
	b := brokertest.Setup(t)
	const value = "npm_brokertestREALvalue0123456789abcdef"
	npmFixture(t, b, value)

	t.Run("child holds a placeholder and a proxy", func(t *testing.T) {
		res := b.AsUser(t, keylatchBin, "run", "npm", "--", "sh", "-c", `printenv NPM_TOKEN; printenv HTTPS_PROXY; printenv KEYLATCH_RUNTIME`)
		if res.Code != 0 {
			t.Fatalf("run npm exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
		}
		lines := strings.Fields(res.Stdout)
		if len(lines) != 3 {
			t.Fatalf("unexpected child output %q", res.Stdout)
		}
		if strings.Contains(res.Output(), value) {
			t.Fatal("the real value reached the child")
		}
		if !strings.Contains(lines[0], "klph_") {
			t.Fatalf("NPM_TOKEN is %q, want a placeholder", lines[0])
		}
		if !proxyPort.MatchString(lines[1]) || lines[2] != "placeholder" {
			t.Fatalf("proxy %q runtime %q: the run was not served at the placeholder runtime", lines[1], lines[2])
		}
	})

	t.Run("npm whoami goes through the swap proxy", func(t *testing.T) {
		if res := b.AsUser(t, "sh", "-c", "command -v npm"); res.Code != 0 {
			t.Skip("npm is not installed")
		}
		// The template binds registry.npmjs.org and the broker's dialer refuses
		// loopback and private addresses, so a local stub registry cannot stand
		// in for it. The real registry refuses the swapped token, with 401 or,
		// from some networks, 403; either is its answer. What shows the request
		// went through the swap proxy is the proxy's own record, not the status.
		// npm sends a token only when its config names one; a real setup has
		// an npmrc that refers to $NPM_TOKEN, which the run sets.
		npmrc := filepath.Join(b.UserDir(t), "npmrc")
		if res := b.AsUser(t, "sh", "-c", `printf '%s\n' '//registry.npmjs.org/:_authToken=${NPM_TOKEN}' > "$1"`, "sh", npmrc); res.Code != 0 {
			t.Fatalf("write %s: %s", npmrc, res.Output())
		}
		// The control: no request of this test has been swapped yet, so a record
		// found after the run is the run's.
		if swapped := substitutedToRegistry(t, b); swapped != "" {
			t.Fatalf("the audit log records a swap to registry.npmjs.org before npm ran, so it cannot show npm's:\n%s", swapped)
		}
		res := b.AsUserWithEnv(t, []string{"NPM_CONFIG_USERCONFIG=" + npmrc}, keylatchBin, "run", "npm", "--", "npm", "whoami")
		out := res.Output()
		if strings.Contains(out, value) {
			t.Fatal("the real value reached the child's output")
		}
		if regexp.MustCompile(`ENOTFOUND|ETIMEDOUT|ECONNREFUSED|EAI_AGAIN`).MatchString(out) {
			t.Skipf("the runner cannot reach registry.npmjs.org: %s", firstLine(out))
		}
		// npm appends the error field of a JSON body to its message ("403
		// Forbidden - GET <url> - <error>"). Every refusal of keylatch's proxy
		// carries one; the registry's answer to an unknown token carries none.
		if refused := regexp.MustCompile(`GET https://registry\.npmjs\.org/-/whoami - (\S+)`).FindStringSubmatch(out); refused != nil {
			t.Fatalf("npm whoami was refused with %q, which is not the registry's answer: keylatch's proxy may have refused it:\n%s", refused[1], out)
		}
		if res.Code != 0 && !regexp.MustCompile(`\bE40[13]\b`).MatchString(out) {
			t.Fatalf("npm whoami exited %d without the registry's answer (401 or 403):\n%s", res.Code, out)
		}
		if substitutedToRegistry(t, b) == "" {
			t.Fatalf("npm whoami got an answer, but the audit log records no swap to registry.npmjs.org: the request did not go through the swap proxy:\n%s", out)
		}
	})

	t.Run("two runs at once use different ports", func(t *testing.T) {
		var wg sync.WaitGroup
		out := make([]string, 2)
		for i := range out {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res := b.AsUser(t, keylatchBin, "run", "npm", "--", "sh", "-c", `printenv HTTPS_PROXY; sleep 4`)
				out[i] = res.Stdout
			}()
		}
		wg.Wait()
		a, c := proxyPort.FindStringSubmatch(out[0]), proxyPort.FindStringSubmatch(out[1])
		if a == nil || c == nil {
			t.Fatalf("a run printed no proxy address: %q %q", out[0], out[1])
		}
		if a[1] == c[1] {
			t.Fatalf("both runs used proxy port %s", a[1])
		}
	})
}

// runtimeSecret returns prefix followed by 40 random hex digits, a value no
// source file and no other process holds until the test hands it out.
func runtimeSecret(t *testing.T, prefix string) string {
	t.Helper()
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return prefix + hex.EncodeToString(b)
}

// TestPlatformsLinuxPlaceholderValueNeverInUserProcesses starts two placeholder
// runs that keep sending requests through the swap proxy and scans, as root,
// every process of the user while they run.
func TestPlatformsLinuxPlaceholderValueNeverInUserProcesses(t *testing.T) {
	b := brokertest.Setup(t)
	// The value is made at run time: a literal in this file would also sit in
	// the memory of the go command that built the test, which the scan reads
	// as a process of the user.
	value := runtimeSecret(t, "npm_brokertestESCAPE")
	npmFixture(t, b, value)
	if res := b.AsUser(t, "sh", "-c", "command -v curl"); res.Code != 0 {
		t.Fatal("curl is not installed: the run cannot send a request through the swap proxy")
	}

	uid := strings.TrimSpace(b.Privileged(t, "id", "-u", b.User.Name).Stdout)
	if _, err := strconv.Atoi(uid); err != nil {
		t.Fatalf("uid of %s: %q", b.User.Name, uid)
	}
	scan := func(needles ...string) string {
		args := append([]string{"-c", scanProcs, uid, strconv.Itoa(os.Getpid())}, needles...)
		res := b.Privileged(t, "python3", args...)
		// The scan reports each needle it found, so its output is redacted
		// before it is printed.
		redacted := func(out string) string {
			for _, n := range needles {
				out = strings.ReplaceAll(out, n, "<needle>")
			}
			return out
		}
		if res.Code != 0 {
			t.Fatalf("scan exited %d:\n%s", res.Code, redacted(res.Output()))
		}
		if strings.Contains(res.Stdout, "ERR ") {
			t.Fatalf("the scan could not read every process, so it proves nothing:\n%s", redacted(res.Stdout))
		}
		return res.Stdout
	}

	// Each child sends a request with its placeholder every second. It prints
	// the status the registry answered through the proxy and where its CA
	// bundle is.
	const child = `i=0
while [ $i -lt 10 ]; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $NPM_TOKEN" https://registry.npmjs.org/-/whoami)
  i=$((i+1)); sleep 1
done
echo "$code"; printenv SSL_CERT_FILE`
	var wg sync.WaitGroup
	var outs [2]string
	for i := range outs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outs[i] = b.AsUser(t, keylatchBin, "run", "npm", "--", "sh", "-c", child).Stdout
		}()
	}

	// The scan must find the placeholder in the children's environment and in
	// their memory before an absent real value means anything.
	deadline := time.Now().Add(8 * time.Second)
	var seen string
	count := func(where string) int {
		pids := map[string]bool{}
		for _, line := range strings.Split(seen, "\n") {
			if f := strings.Fields(line); len(f) == 4 && f[0] == "HIT" && f[2] == where && f[3] == "klph_" {
				pids[f[1]] = true
			}
		}
		return len(pids)
	}
	for time.Now().Before(deadline) {
		seen = scan("klph_")
		if count("environ") >= 2 && count("mem") >= 2 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if count("environ") < 2 || count("mem") < 2 {
		t.Fatalf("the scan did not find the placeholder in the memory of both children, so it proves nothing:\n%s", seen)
	}
	// Scan again after the requests began: the swapped value must still be absent.
	time.Sleep(2 * time.Second)
	if hits := scan(value); strings.TrimSpace(hits) != "" {
		t.Fatalf("the real value is visible to the user's processes:\n%s", strings.ReplaceAll(hits, value, "<value>"))
	}
	wg.Wait()

	var bundles []string
	for _, out := range outs {
		f := strings.Fields(out)
		if len(f) != 2 {
			t.Fatalf("unexpected child output %q", out)
		}
		switch f[0] {
		case "000":
			t.Fatalf("the child could not reach registry.npmjs.org through the proxy, so no request was swapped")
		case "401", "403", "200":
		default:
			t.Fatalf("registry answered %s through the proxy", f[0])
		}
		bundles = append(bundles, f[1])
	}

	t.Run("session CA bundle holds no key", func(t *testing.T) {
		for _, p := range bundles {
			res := b.Privileged(t, "sh", "-c", `test -f "$1" && grep -c "PRIVATE KEY" "$1"; true`, "sh", p)
			if n := strings.TrimSpace(res.Stdout); n != "" && n != "0" {
				t.Fatalf("the CA bundle %s carries a private key", p)
			}
		}
	})

	t.Run("broker memory and state are closed to the user", func(t *testing.T) {
		b.AssertStateUnreadable(t)
		pid := strings.TrimSpace(b.Privileged(t, "sh", "-c", `pgrep -u keylatch -f 'keylatchd broker' | head -n1`).Stdout)
		if pid == "" {
			t.Fatal("no broker process runs as keylatch")
		}
		rootRes := b.Privileged(t, "python3", "-c", memProbe, pid)
		addr := ""
		for _, line := range strings.Split(rootRes.Stdout, "\n") {
			if a, ok := strings.CutPrefix(line, "ADDR "); ok {
				addr = a
			}
		}
		if addr == "" || !strings.Contains(rootRes.Stdout, "mem=OK") || !strings.Contains(rootRes.Stdout, "maps=OK") {
			t.Fatalf("root cannot read the broker's memory, so the user's refusal proves nothing:\n%s", rootRes.Output())
		}
		user := b.AsUser(t, "python3", "-c", memProbe, pid, addr)
		for _, what := range []string{"maps", "environ", "mem"} {
			if !strings.Contains(user.Stdout, what+"=EACCES") && !strings.Contains(user.Stdout, what+"=EPERM") {
				t.Fatalf("the user's access to the broker's %s (pid %s) was not refused:\n%s", what, pid, user.Output())
			}
		}
	})
}

// TestPlatformsLinuxAdapter opens a Postgres adapter session through the
// installed broker. It does not reach a database: the template binds
// *.supabase.co and the broker's dialer refuses loopback and private
// addresses, so no database on the runner can be a target. The upstream login
// with the stored password is covered in-process by internal/brokerd
// TestPartitionServesAdapter.
func TestPlatformsLinuxAdapter(t *testing.T) {
	b := brokertest.Setup(t)
	b.RequirePresence(t)
	const value = "db-brokertestREALpassword0123456789"
	b.SeedUserStore(t, "seed-value-not-used")
	var cfgDir string
	for _, kv := range b.UserEnv {
		if v, ok := strings.CutPrefix(kv, "KEYLATCH_CONFIG_DIR="); ok {
			cfgDir = v
		}
	}
	secrets := []string{"SUPABASE_SERVICE_ROLE_KEY=srk-unused", "SUPABASE_DB_PASSWORD=" + value}
	if res := b.AsUserBeforeBroker(t, secrets, keylatchBin, "connection", "add", "supabase", "--non-interactive", "--no-test", "--from-env", "--field", "url=https://abc.supabase.co"); res.Code != 0 {
		t.Fatalf("connect supabase exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}
	doc := `{"schema_version":2,"connection":"supabase","default":"deny","callers":{"host":{"allow":true,"runtimes":["adapter"]},"human":{"allow":true},"agent":"deny","service":"deny"}}`
	if res := b.AsUser(t, "sh", "-c", `printf '%s\n' "$1" > "$2"`, "sh", doc, cfgDir+"/policy.d/supabase.json"); res.Code != 0 {
		t.Fatalf("write policy: %s", res.Output())
	}
	if res := b.Adopt(t); res.Code != 0 {
		t.Fatalf("broker adopt exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}
	res := b.AsUser(t, keylatchBin, "run", "--runtime", "adapter", "--target", "db.abc.supabase.co:5432", "--db-user", "app_owner", "supabase", "--", "sh", "-c", `printenv PGPASSWORD; printenv PGUSER`)
	if res.Code != 0 {
		t.Fatalf("run --runtime adapter exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}
	if strings.Contains(res.Output(), value) {
		t.Fatal("the database password reached the child")
	}
	got := strings.Fields(res.Stdout)
	if len(got) != 2 || !strings.HasPrefix(got[0], "klph_") || got[1] != "app_owner" {
		t.Fatalf("child saw %q, want a session token and the role", res.Stdout)
	}
	evil := b.AsUser(t, keylatchBin, "run", "--runtime", "adapter", "--target", "evil.example.com:5432", "supabase", "--", "true")
	if evil.Code == 0 {
		t.Fatal("a database outside the template's hosts was served")
	}
	if !strings.Contains(evil.Output(), "adapter hosts") {
		t.Fatalf("the refusal does not name the adapter hosts:\n%s", evil.Output())
	}
}

// TestPlatformsLinuxOtherPartition shows another user gets nothing of the first
// user's connection.
func TestPlatformsLinuxOtherPartition(t *testing.T) {
	b := brokertest.Setup(t)
	const value = "npm_brokertestOTHERvalue0123456789abcdefgh"
	npmFixture(t, b, value)
	res := b.AsOther(t, keylatchBin, "run", "npm", "--", "sh", "-c", "printenv NPM_TOKEN")
	if res.Code == 0 {
		t.Fatalf("another user ran npm through the first user's partition:\n%s", strings.ReplaceAll(res.Output(), value, "<value>"))
	}
	if !regexp.MustCompile(`(?i)no policy|policy denies|no connection|not bootstrapped|unknown connection|not found`).MatchString(res.Output()) {
		t.Fatalf("the refusal does not say the other user has no such connection or policy:\n%s", res.Output())
	}
	if strings.Contains(res.Output(), value) {
		t.Fatal("the real value reached another user")
	}
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}
