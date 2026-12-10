package vmtunnel

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/keylatch/keylatch/internal/vmguest"
)

var pathRE = regexp.MustCompile(`^/[A-Za-z0-9._/+@=,:-]*$`)

func safePath(p string) bool {
	return p != "" && len(p) <= 4096 && path.Clean(p) == p && pathRE.MatchString(p)
}

// CheckScriptPath is where the check script lives on the VM.
func CheckScriptPath(home string) (string, error) {
	p, err := vmguest.PathsFor(home)
	if err != nil {
		return "", err
	}
	return path.Join(p.ConfigDir, "vm-check"), nil
}

// sq quotes a value for a single-quoted shell word. Every value passed here
// has already been checked against an alphabet with no quote, so this only
// refuses what should not be there.
func sq(s string) string {
	if strings.ContainsAny(s, "'\n\r\x00") {
		panic("vmtunnel: a value that was not validated reached a script")
	}
	return "'" + s + "'"
}

// heredocDelimiter returns a delimiter that is not a line of any body.
func heredocDelimiter(bodies ...string) (string, error) {
	for range 8 {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		d := "KEYLATCH_" + strings.ToUpper(hex.EncodeToString(b))
		clean := true
		for _, body := range bodies {
			for _, line := range strings.Split(body, "\n") {
				if strings.TrimSpace(line) == d {
					clean = false
				}
			}
		}
		if clean {
			return d, nil
		}
	}
	return "", errors.New("no safe delimiter")
}

const prelude = `set -eu
umask 077
`

func homeGuard(home string) string {
	return `[ "${HOME-}" = ` + sq(home) + ` ] || { echo 'keylatch: the home directory is not the expected one' >&2; exit 3; }
`
}

const putFunc = `put() {
	d=${1%/*}
	if [ -L "$d" ]; then echo "keylatch: $d is a symbolic link" >&2; exit 5; fi
	mkdir -p "$d"
	t=$(mktemp "$d/.keylatch-XXXXXX") || exit 5
	if cat > "$t" && chmod "$2" "$t" && mv -f "$t" "$1"; then :; else rm -f "$t"; exit 5; fi
}
`

// CheckScript renders the script the dedicated key runs on the VM. It prints
// key=value lines about git, the installed files, the token file and each
// repository, changes nothing and contains no secret.
func CheckScript(c vmguest.Config) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	if len(c.Repositories) == 0 {
		return "", errors.New("no repository to check")
	}
	p, _ := vmguest.PathsFor(c.Home)
	ap, _ := netip.ParseAddrPort(c.Listener)
	owner, _, _ := strings.Cut(c.Repositories[0], "/")
	var repos strings.Builder
	for _, r := range c.Repositories {
		repos.WriteString("check " + sq(r) + "\n")
	}
	return strings.NewReplacer(
		"@MARKER@", vmguest.Marker, "@CA@", sq(p.CA), "@GITCONF@", sq(p.GitConf),
		"@HELPER@", sq(p.GitCredential), "@TOKEN@", sq(p.Token),
		"@OWNER@", owner, "@PORT@", strconv.Itoa(int(ap.Port())),
		"@FIRST@", c.Repositories[0], "@REPOS@", repos.String(),
	).Replace(`#!/bin/sh
# @MARKER@
# Reports whether git on this VM reaches GitHub through the local listener.
# It changes nothing and holds no secret: one key=value line per fact.
exec </dev/null
LC_ALL=C
GIT_TERMINAL_PROMPT=0
export LC_ALL GIT_TERMINAL_PROMPT
command -v git >/dev/null 2>&1 || { echo git=no; exit 0; }
echo git=ok
files=no
if [ -r @CA@ ] && [ -r @GITCONF@ ] && [ -x @HELPER@ ] &&
	git config --global --get-all include.path 2>/dev/null | grep -Fxq -- @GITCONF@; then files=ok; fi
echo files=$files
tokenfile=no
[ -s @TOKEN@ ] && tokenfile=ok
echo tokenfile=$tokenfile
slow='-c http.lowSpeedLimit=1 -c http.lowSpeedTime=20'
# A made-up password: the listener must answer 407.
e=$(git -c 'http.https://github.com/@OWNER@/.proxy=http://@OWNER@:keylatch-check@127.0.0.1:@PORT@' $slow ls-remote 'https://github.com/@FIRST@' HEAD 2>&1 >/dev/null)
case $e in
	*"code 407"*|*"response 407"*|*"error: 407"*) echo reach=ok ;;
	*) echo reach=no ;;
esac
t=ok
c=ok
check() {
	if e=$(git $slow ls-remote "https://github.com/$1" HEAD 2>&1 >/dev/null); then echo "repo=$1 ok"; return; fi
	case $e in
		*"code 407"*|*"response 407"*|*"error: 407"*) t=no ;;
		*"SSL certificate problem"*|*"certificate verification failed"*|*"error adding trust anchors"*|*"error setting certificate"*) c=no ;;
	esac
	echo "repo=$1 no"
}
@REPOS@echo token=$t
echo cert=$c
`), nil
}

// InstallScript renders the script that writes the guest files and adds the
// git include. The rendered files come from vmguest. It looks at everything
// first (a symbolic link in place of a directory, a gh of the person's own),
// writes every file beside its place, then moves them in; when a step fails
// the files moved so far are put back as they were, so the VM is never left
// half configured. The token is not part of it.
func InstallScript(c vmguest.Config, check string) (string, error) {
	files, err := c.Render()
	if err != nil {
		return "", err
	}
	p, _ := vmguest.PathsFor(c.Home)
	checkPath, _ := CheckScriptPath(c.Home)
	files = append(files, vmguest.File{Path: checkPath, Mode: 0o700, Content: []byte(check)})
	bodies := make([]string, len(files))
	for i, f := range files {
		if !safePath(f.Path) || strings.ContainsRune(string(f.Content), 0) {
			return "", errors.New("a file cannot be written safely")
		}
		bodies[i] = ensureNewline(string(f.Content))
	}
	delim, err := heredocDelimiter(bodies...)
	if err != nil {
		return "", err
	}
	marker, wrapper := sq(vmguest.Marker), sq(p.GHWrapper)
	var b strings.Builder
	b.WriteString(prelude + homeGuard(c.Home))
	b.WriteString("command -v git >/dev/null 2>&1 || { echo 'keylatch: git is not installed' >&2; exit 4; }\n")
	// Look first.
	for _, f := range files {
		d := sq(path.Dir(f.Path))
		b.WriteString("if [ -L " + d + " ]; then echo 'keylatch: " + path.Dir(f.Path) + " is a symbolic link, so nothing was changed' >&2; exit 5; fi\n")
		b.WriteString("if [ -d " + sq(f.Path) + " ]; then echo 'keylatch: " + f.Path + " is a directory, so nothing was changed' >&2; exit 5; fi\n")
	}
	if c.GHPath != "" {
		b.WriteString("if [ -e " + wrapper + " ] && ! grep -q " + marker + " " + wrapper + " 2>/dev/null; then echo 'keylatch: there is already a gh of your own in ~/.local/bin, so nothing was changed' >&2; exit 6; fi\n")
	}
	// Write beside.
	b.WriteString("stage=$(mktemp -d \"$HOME/.keylatch-stage-XXXXXX\") || exit 5\n")
	b.WriteString("trap 'rm -rf \"$stage\"' EXIT\n")
	for i, f := range files {
		fmt.Fprintf(&b, "cat > \"$stage/new%d\" <<'%s'\n%s%s\n", i, delim, bodies[i], delim)
		fmt.Fprintf(&b, "chmod %04o \"$stage/new%d\" || exit 5\n", f.Mode.Perm(), i)
	}
	// Move in, and back out when a step fails.
	b.WriteString("fail() {\n\techo \"keylatch: $1, so the earlier state was restored\" >&2\n")
	for i := len(files) - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "\tif [ -n \"${d%d-}\" ]; then if [ -e \"$stage/old%d\" ]; then mv -f \"$stage/old%d\" %s; else rm -f %s; fi; fi\n", i, i, i, sq(files[i].Path), sq(files[i].Path))
	}
	n := len(files)
	if c.GHPath == "" {
		fmt.Fprintf(&b, "\tif [ -n \"${d%d-}\" ]; then mv -f \"$stage/old%d\" %s; fi\n", n, n, wrapper)
	}
	b.WriteString("\texit 7\n}\n")
	b.WriteString("mkdir -p " + sq(p.ConfigDir) + " && chmod 700 " + sq(p.ConfigDir) + " || fail 'the settings folder could not be made'\n")
	for i, f := range files {
		fmt.Fprintf(&b, "mkdir -p %s || fail 'a folder could not be made'\n", sq(path.Dir(f.Path)))
		fmt.Fprintf(&b, "if [ -e %s ]; then mv -f %s \"$stage/old%d\" || fail 'a file could not be replaced'; fi\n", sq(f.Path), sq(f.Path), i)
		fmt.Fprintf(&b, "mv -f \"$stage/new%d\" %s || fail 'a file could not be written'; d%d=1\n", i, sq(f.Path), i)
	}
	if c.GHPath == "" {
		fmt.Fprintf(&b, "if [ -f %s ] && grep -q %s %s; then mv -f %s \"$stage/old%d\" && d%d=1; fi\n", wrapper, marker, wrapper, wrapper, n, n)
	}
	b.WriteString("if ! git config --global --get-all include.path 2>/dev/null | grep -Fxq -- " + sq(p.GitConf) + "; then git config --global --add include.path " + sq(p.GitConf) + " || fail 'the git settings could not be changed'; fi\n")
	return b.String(), nil
}

// TokenScript renders the script that stores the token. The token is part of
// the script text, which travels over standard input only.
func TokenScript(home, token string) (string, error) {
	p, err := vmguest.PathsFor(home)
	if err != nil {
		return "", err
	}
	if !vmguest.ValidToken(token) {
		return "", errors.New("the token has an unexpected format")
	}
	delim, err := heredocDelimiter(token)
	if err != nil {
		return "", err
	}
	return prelude + homeGuard(home) + putFunc +
		"mkdir -p " + sq(p.ConfigDir) + " && chmod 700 " + sq(p.ConfigDir) + "\n" +
		"put " + sq(p.Token) + " 0600 <<'" + delim + "'\n" + token + "\n" + delim + "\n", nil
}

// KeyScript renders the script that adds the dedicated key to authorized_keys
// and drops an earlier key of the same VM. The file is edited in place so a
// symbolic link to it, which dotfile managers make, stays.
func KeyScript(home, name, line string) (string, error) {
	if _, err := vmguest.PathsFor(home); err != nil {
		return "", err
	}
	if !ValidName(name) || strings.ContainsAny(line, "\n\r\x00") {
		return "", errors.New("the key cannot be installed safely")
	}
	delim, err := heredocDelimiter(line)
	if err != nil {
		return "", err
	}
	tag := regexp.QuoteMeta(KeyTag(name))
	return prelude + homeGuard(home) + `mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
f=$HOME/.ssh/authorized_keys
t=$(mktemp "$HOME/.ssh/.keylatch-XXXXXX")
trap 'rm -f "$t"' EXIT
if [ -f "$f" ]; then grep -v -- ` + sq(" "+tag+"$") + ` "$f" > "$t" || [ $? -eq 1 ]; fi
cat >> "$t" <<'` + delim + `'
` + line + `
` + delim + `
cat "$t" > "$f"
chmod 600 "$f"
`, nil
}

// UninstallScript renders the script that takes back what the install and the
// key script added: the files of Keylatch (the gh wrapper only when it is
// ours), the git include, the key of this VM, and the settings folder when it
// is empty. Anything else stays.
func UninstallScript(home, name string) (string, error) {
	p, err := vmguest.PathsFor(home)
	if err != nil {
		return "", err
	}
	if !ValidName(name) {
		return "", errors.New("the name is not valid")
	}
	checkPath, _ := CheckScriptPath(home)
	tag := regexp.QuoteMeta(KeyTag(name))
	pattern := "^" + regexp.QuoteMeta(p.GitConf) + "$"
	var b strings.Builder
	b.WriteString("set -u\numask 077\n" + homeGuard(home))
	for _, f := range []string{p.Token, p.CA, p.GitConf, p.GitCredential, checkPath} {
		b.WriteString("rm -f " + sq(f) + "\n")
	}
	b.WriteString("if [ -f " + sq(p.GHWrapper) + " ] && grep -q " + sq(vmguest.Marker) + " " + sq(p.GHWrapper) + "; then rm -f " + sq(p.GHWrapper) + "; fi\n")
	b.WriteString("if command -v git >/dev/null 2>&1; then git config --global --unset include.path " + sq(pattern) + " || true; fi\n")
	b.WriteString("rmdir " + sq(p.ConfigDir) + " 2>/dev/null || true\n")
	b.WriteString(`f=$HOME/.ssh/authorized_keys
if [ -f "$f" ]; then
	t=$(mktemp "$HOME/.ssh/.keylatch-XXXXXX") || exit 5
	grep -v -- ` + sq(" "+tag+"$") + ` "$f" > "$t" || [ $? -eq 1 ] || { rm -f "$t"; exit 5; }
	cat "$t" > "$f"
	rm -f "$t"
fi
`)
	return b.String(), nil
}

func ensureNewline(s string) string {
	if strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

// Probe is what the VM reports before anything is installed.
type Probe struct {
	Home     string
	Git      bool
	GH       string
	HostKeys []string
	// GHBypassed is true when a gh is installed but ~/.local/bin does not come
	// before it in PATH, so the wrapper would be skipped.
	GHBypassed bool
	// FreePort is the first candidate port nothing listens on, or 0.
	FreePort int
}

// ProbeScript renders the read-only script that finds the home directory, git,
// an installed gh (not our own wrapper), the host keys and a free loopback
// port among the candidates.
func ProbeScript(candidates []int) (string, error) {
	var list []string
	for _, c := range candidates {
		if c < 1024 || c > 65535 {
			return "", errors.New("candidate port out of range")
		}
		list = append(list, strconv.Itoa(c))
	}
	return `printf 'home=%s\n' "${HOME-}"
if command -v git >/dev/null 2>&1; then
	echo git=ok
	for p in ` + strings.Join(list, " ") + `; do
		e=$(GIT_TERMINAL_PROMPT=0 LC_ALL=C git -c "http.proxy=http://keylatch:probe@127.0.0.1:$p" -c http.lowSpeedLimit=1 -c http.lowSpeedTime=10 ls-remote https://example.invalid/probe.git 2>&1 </dev/null >/dev/null)
		case $e in *refused*|*"Failed to connect"*|*"Couldn't connect"*) echo freeport=$p; break ;; esac
	done
else
	echo git=no
fi
IFS=:
seen=no
for d in $PATH; do
	[ -n "$d" ] || continue
	[ "$d" = "${HOME-}/.local/bin" ] && seen=yes
	g=$d/gh
	[ "$g" = "${HOME-}/.local/bin/gh" ] && continue
	if [ -x "$g" ] && [ ! -d "$g" ]; then printf 'gh=%s\nghfirst=%s\n' "$g" "$seen"; break; fi
done
unset IFS
for f in /etc/ssh/ssh_host_*_key.pub; do
	[ -r "$f" ] || continue
	kt=; kb=
	read -r kt kb rest < "$f" || true
	[ -n "$kb" ] && printf 'hostkey=%s %s\n' "$kt" "$kb"
done
exit 0
`, nil
}

// RandomPorts returns n distinct ports from the range that is neither
// reserved nor handed out by the system for outgoing connections.
func RandomPorts(n int) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	for len(out) < n {
		v, err := rand.Int(rand.Reader, big.NewInt(40000))
		if err != nil {
			return nil, err
		}
		p := 20000 + int(v.Int64())
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func keyValues(out []byte, fn func(k, v string) bool) {
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimRight(l, "\r")
		if k, v, ok := strings.Cut(l, "="); ok && fn(k, v) {
			return
		}
	}
}

// ParseProbe reads the probe's output. Anything it does not recognize is
// dropped, so what the VM prints cannot reach a later script unchecked.
func ParseProbe(out []byte, candidates []int) (Probe, error) {
	var p Probe
	keyValues(out, func(k, v string) bool {
		switch k {
		case "home":
			if _, err := vmguest.PathsFor(v); err == nil && p.Home == "" {
				p.Home = v
			}
		case "git":
			p.Git = v == "ok"
		case "gh":
			if safePath(v) && p.GH == "" {
				p.GH = v
			}
		case "ghfirst":
			p.GHBypassed = v == "no"
		case "hostkey":
			if pubKeyRE.MatchString(v) && len(p.HostKeys) < 8 {
				p.HostKeys = append(p.HostKeys, v)
			}
		case "freeport":
			if n, err := strconv.Atoi(v); err == nil && p.FreePort == 0 && contains(candidates, n) {
				p.FreePort = n
			}
		}
		return false
	})
	if p.Home == "" {
		return Probe{}, errors.New("the VM did not report a usable home directory")
	}
	return p, nil
}

func contains(l []int, n int) bool {
	for _, x := range l {
		if x == n {
			return true
		}
	}
	return false
}

// Check is what the check script reported.
type Check struct {
	// Ran is true when the script printed anything it knows.
	Ran                                       bool
	Git, Files, TokenFile, Reach, Token, Cert bool
	Repos                                     map[string]bool
}

var repoLineRE = regexp.MustCompile(`^([A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}) (ok|no)$`)

// ParseCheck reads the check script's output. A fact that is missing is false.
func ParseCheck(out []byte) Check {
	c := Check{Repos: map[string]bool{}}
	keyValues(out, func(k, v string) bool {
		ok := v == "ok"
		switch k {
		case "git", "files", "tokenfile", "reach", "token", "cert", "repo":
			c.Ran = true
		}
		switch k {
		case "git":
			c.Git = ok
		case "files":
			c.Files = ok
		case "tokenfile":
			c.TokenFile = ok
		case "reach":
			c.Reach = ok
		case "token":
			c.Token = ok
		case "cert":
			c.Cert = ok
		case "repo":
			if m := repoLineRE.FindStringSubmatch(v); m != nil {
				c.Repos[m[1]] = m[2] == "ok"
			}
		}
		return false
	})
	return c
}
