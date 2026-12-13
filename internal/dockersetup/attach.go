package dockersetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/onboarding"
)

// FolderLabel is the label that tools which start dev containers put on the
// container, with the project folder as its value.
const FolderLabel = "devcontainer.local_folder"

// metadataLabel holds the settings the dev container tools merged for the
// container, one entry per layer; the last remoteUser wins.
const metadataLabel = "devcontainer.metadata"

var (
	// containerNameRE is what Docker accepts as a container name. It cannot
	// start with a dash, so a name is never read as an option.
	containerNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
	containerIDRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	passRE          = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	userRE          = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*(:[a-zA-Z0-9_][a-zA-Z0-9_.-]*)?$`)
	runUserDirRE    = regexp.MustCompile(`^/run/user/[0-9]+$`)
)

// riskyCaps are capabilities that let a process in the container reach the
// computer or other containers, not only itself. NET_ADMIN is here because the
// container shares a network with other containers and could change how they
// are reached. SYS_PTRACE is not: dev container templates add it, and without
// the computer's process space it reaches only the container's own processes.
var riskyCaps = map[string]bool{
	"ALL": true, "NET_ADMIN": true, "SYS_ADMIN": true, "SYS_MODULE": true, "SYS_RAWIO": true, "SYS_BOOT": true,
	"DAC_READ_SEARCH": true, "SYS_TIME": true, "MAC_ADMIN": true, "MAC_OVERRIDE": true,
	"BPF": true, "PERFMON": true, "SYSLOG": true,
}

// inspected is what the attach reads from docker inspect.
type inspected struct {
	ID     string `json:"Id"`
	Name   string
	State  struct{ Running bool }
	Config struct {
		User   string
		Image  string
		Env    []string
		Labels map[string]string
	}
	HostConfig struct {
		Privileged        bool
		PidMode           string
		NetworkMode       string
		IpcMode           string
		UsernsMode        string
		UTSMode           string
		CgroupnsMode      string
		Runtime           string
		CapAdd            []string
		SecurityOpt       []string
		Devices           []json.RawMessage
		DeviceCgroupRules []string
	}
	Mounts []struct {
		Type        string
		Name        string
		Source      string
		Destination string
	}
	NetworkSettings struct {
		Networks map[string]json.RawMessage
	}
}

type candidate struct {
	id, name, folder string
	// exact is set when the label names the person's own folder, not one above it.
	exact bool
}

// Attach connects one running container to the gateway: it joins the
// container to the agents' network, puts the pass in a file only the
// container's user can read, adds one marked block to that user's shell
// profile, and sends a request from inside. It changes nothing on this
// computer, and nothing in a project.
type Attach struct {
	Stack *Stack
	// Agent names the container to attach. Empty means the dev container of Folder.
	Agent string
	// Folder is the folder the person is in; the dev container is found from it.
	Folder string
	// Next is the command a person runs to try again, shown after a failure.
	Next string

	cands []candidate
	// last is what the latest Find returned.
	last error
	// ref is what docker inspect is given: a validated name, or an exact id.
	ref  string
	info *inspected
	// title is what the screen calls the container.
	title string
	// folder is the label's folder, empty for a container named by --agent.
	folder string
	// exact, confirmed and accepted say that the label names this very folder,
	// that the person confirmed or picked it, and that the person accepted its
	// weakened confinement.
	exact, confirmed, accepted bool
	// goos is the system of the person's computer; empty means the one of the stack.
	goos string
}

func (a *Attach) fail(e *onboarding.NextStepError, cause error) error {
	c := *e
	c.Next = a.Next
	return c.With(cause)
}

func (a *Attach) user() (string, error) {
	u := a.info.Config.User
	var layers []struct {
		RemoteUser    string `json:"remoteUser"`
		ContainerUser string `json:"containerUser"`
	}
	if raw := a.info.Config.Labels[metadataLabel]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &layers); err == nil {
			for _, l := range layers {
				if l.ContainerUser != "" {
					u = l.ContainerUser
				}
			}
			for _, l := range layers {
				if l.RemoteUser != "" {
					u = l.RemoteUser
				}
			}
		}
	}
	if u != "" && !userRE.MatchString(u) {
		return "", a.fail(onboarding.ErrContainerUser, nil)
	}
	return u, nil
}

// Title names the container for the screen.
func (a *Attach) Title() string { return a.title }

// Find finds the container and refuses one that can control Docker. It
// returns a *NextStepError.
func (a *Attach) Find(ctx context.Context) error {
	a.last = a.find(ctx)
	return a.last
}

func (a *Attach) find(ctx context.Context) error {
	if a.ref == "" {
		if a.Agent != "" {
			if !containerNameRE.MatchString(a.Agent) {
				return a.fail(onboarding.ErrContainerNone, nil)
			}
			a.ref, a.title, a.folder = a.Agent, `the container "`+a.Agent+`"`, ""
		} else {
			if err := a.lookup(ctx); err != nil {
				return err
			}
			switch len(a.cands) {
			case 0:
				return a.fail(onboarding.ErrDevContainerNone, nil)
			case 1:
				a.use(a.cands[0])
			default:
				return a.fail(onboarding.ErrDevContainerSeveral, nil)
			}
		}
	}
	return a.inspect(ctx)
}

// Choose lets the person pick among several dev containers of the folder. With
// fewer there is nothing to choose, and it returns what Find reported.
func (a *Attach) Choose(ctx context.Context, ask onboarding.Asker) error {
	if len(a.cands) < 2 {
		return a.last
	}
	names := make([]string, len(a.cands))
	for i, c := range a.cands {
		names[i] = c.name
	}
	got, err := ask.Ask(ctx, "More than one dev container is running for this folder. Which one?", names)
	if err != nil {
		return err
	}
	for _, c := range a.cands {
		if c.name == got {
			a.use(c)
			a.confirmed = true
			return nil
		}
	}
	return a.fail(onboarding.ErrDevContainerSeveral, nil)
}

func (a *Attach) use(c candidate) {
	a.ref, a.folder, a.exact = c.id, c.folder, c.exact
	a.title = `the dev container for "` + baseOf(c.folder) + `"`
}

// lookup lists the running containers that carry the folder label and keeps
// those whose folder holds the person's folder, the deepest one first.
func (a *Attach) lookup(ctx context.Context) error {
	out, err := a.Stack.Docker.Output(ctx, nil, "ps", "--no-trunc", "--filter", "label="+FolderLabel,
		"--format", "{{.ID}}\t{{.Names}}\t{{.Label \""+FolderLabel+"\"}}")
	if err != nil {
		return onboarding.ErrDockerStopped.With(err)
	}
	here := a.hostKeys(a.Folder)
	best := -1
	a.cands = nil
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.SplitN(line, "\t", 3)
		if len(f) != 3 || !containerIDRE.MatchString(f[0]) {
			continue
		}
		folder := strings.TrimRight(f[2], `/\`)
		depth, exact := -1, false
		// The label may spell the folder another way than the shell does (a
		// short name on Windows, a link), so the folder is compared as written
		// and as it resolves.
		for _, sp := range a.hostKeys(folder) {
			for _, h := range here {
				if within(h, sp) && len(folder) > depth {
					depth = len(folder)
				}
				exact = exact || h == sp
			}
		}
		if depth < 0 || depth < best {
			continue
		}
		if depth > best {
			best, a.cands = depth, nil
		}
		a.cands = append(a.cands, candidate{id: f[0], name: strings.TrimPrefix(strings.Split(f[1], ",")[0], "/"), folder: folder, exact: exact})
	}
	return nil
}

// os is the system the person's computer runs. Tests set it to run the rules of
// another system.
func (a *Attach) os() string {
	if a.goos != "" {
		return a.goos
	}
	if a.Stack != nil && a.Stack.OS != "" {
		return a.Stack.OS
	}
	return goos
}

// foldsCase reports a system whose file names do not tell capitals apart.
func (a *Attach) foldsCase() bool { return a.os() == "windows" || a.os() == "darwin" }

// slashed is a path of the person's computer with slashes, cleaned, and
// lower-cased where capitals do not matter.
func (a *Attach) slashed(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if len(p) >= 2 && p[1] == ':' && (p[0]|0x20) >= 'a' && (p[0]|0x20) <= 'z' {
		// The drive is set aside, so ".." cannot climb past the root into a relative key.
		p = p[:2] + path.Clean("/"+p[2:])
	} else {
		p = path.Clean(p)
	}
	if a.foldsCase() {
		p = strings.ToLower(p)
	}
	return p
}

// hostKeys are the spellings of a folder of the person's computer that it is
// compared by: as written, and, on the computer the command runs on, as its
// links resolve.
func (a *Attach) hostKeys(p string) []string {
	keys := []string{a.slashed(p)}
	if a.os() == runtime.GOOS {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			keys = append(keys, a.slashed(r))
		}
	}
	return keys
}

// baseOf is the last element of a folder of the person's computer, whichever
// slashes it is written with.
func baseOf(p string) string { return path.Base(strings.ReplaceAll(p, `\`, "/")) }

// within reports whether p is dir or lies under it. Both are slash paths:
// inside a container and Docker's own machine that is so on every system, and
// paths of the person's computer are turned into slash paths before they are
// compared.
func within(p, dir string) bool {
	if p == dir {
		return true
	}
	return strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// inspect reads the container and keeps its exact id, so nothing later can be
// aimed at another container by a name or an id prefix.
func (a *Attach) inspect(ctx context.Context) error {
	out, err := a.Stack.Docker.Output(ctx, nil, "inspect", "--type", "container", "--format", "{{json .}}", a.ref)
	if err != nil {
		return a.fail(onboarding.ErrContainerNone, err)
	}
	var in inspected
	if err := json.Unmarshal(out, &in); err != nil || !containerIDRE.MatchString(in.ID) {
		return a.fail(onboarding.ErrContainerNone, err)
	}
	if in.Name != "/"+a.ref && !strings.HasPrefix(in.ID, a.ref) {
		return a.fail(onboarding.ErrContainerNone, nil)
	}
	if !in.State.Running {
		return a.fail(onboarding.ErrContainerNone, nil)
	}
	if why := a.controlsDocker(&in); why != "" {
		return a.failWith(onboarding.ErrContainerControlsDocker, why)
	}
	a.ref, a.info = in.ID, &in
	return nil
}

// controlsDocker reports a container that can start, read or change other
// containers or the computer, so Keylatch cannot keep its keys from it.
func (a *Attach) controlsDocker(in *inspected) string {
	h := &in.HostConfig
	switch {
	case h.Privileged:
		return "Start it without --privileged."
	case len(h.Devices) > 0:
		return "Start it without --device."
	case len(h.DeviceCgroupRules) > 0:
		return "Start it without --device-cgroup-rule."
	case weakRuntime[strings.ToLower(h.Runtime)]:
		return "Start it without --runtime " + shown(h.Runtime) + "."
	}
	for _, m := range []struct{ flag, mode string }{{"--pid", h.PidMode}, {"--network", h.NetworkMode}, {"--ipc", h.IpcMode}} {
		if m.mode == "host" || strings.HasPrefix(m.mode, "container:") {
			return "Start it without " + m.flag + "=" + shown(m.mode) + "."
		}
	}
	for _, m := range []struct{ flag, mode string }{{"--userns", h.UsernsMode}, {"--uts", h.UTSMode}, {"--cgroupns", h.CgroupnsMode}} {
		if m.mode == "host" {
			return "Start it without " + m.flag + "=host."
		}
	}
	for _, c := range h.CapAdd {
		if riskyCaps[strings.TrimPrefix(strings.ToUpper(c), "CAP_")] {
			return "Start it without --cap-add " + shown(c) + "."
		}
	}
	for _, e := range in.Config.Env {
		if strings.HasPrefix(e, "DOCKER_HOST=") {
			return "Remove the DOCKER_HOST setting from it."
		}
	}
	l := in.Config.Labels
	if l["com.docker.compose.project"] == a.Stack.Project && l["com.docker.compose.service"] == service {
		return "This is Keylatch's own gateway. Name the container of your agent instead."
	}
	for _, m := range in.Mounts {
		// A named volume's source is a folder Docker made under its own; only a bind names a path of the person's.
		switch {
		case m.Name == a.Stack.volume("secrets"):
			return "Stop mounting the Docker volume " + shown(m.Name) + "."
		case m.Type != "volume" && reachesDocker(m.Source):
			return "Stop mounting " + shown(m.Source) + " into it."
		case m.Type != "volume" && m.Source != "" && !a.placed(m.Source):
			return a.unplacedReason(m.Source)
		case m.Type != "volume" && a.reachesState(m.Source):
			return "Stop mounting " + shown(m.Source) + " into it."
		case reachesDocker(m.Destination):
			return "Stop mounting anything at " + shown(m.Destination) + " in it."
		}
	}
	return ""
}

// shown quotes a value that came from docker for the screen, and keeps it short.
func shown(v string) string {
	if len(v) > 100 {
		v = v[:100] + "..."
	}
	return strconv.Quote(v)
}

// failWith is fail with one more sentence that says what to change.
func (a *Attach) failWith(e *onboarding.NextStepError, change string) error {
	c := *e
	c.Next = a.Next
	c.Message += " " + change
	return &c
}

// weakRuntime lists container runtimes that give the container more of the
// computer than the default one. Sandboxing runtimes such as gVisor and Kata
// give less and are allowed.
var weakRuntime = map[string]bool{"nvidia": true, "nvidia-container-runtime": true}
var (
	driveRE = regexp.MustCompile(`^[A-Za-z]:(/|$)`)
	// desktopMounts are where Docker Desktop shows the drives of a Windows computer.
	desktopMounts = []string{"/run/desktop/mnt/host/", "/mnt/host/", "/host_mnt/"}
	// wslMounts are how the Windows drives and Docker Desktop's data look from
	// inside WSL. Keylatch cannot place them on the computer, so it refuses them.
	wslMounts = []string{"/run/desktop/mnt/host/", "/mnt/host/", "/mnt/wsl/"}
)

// sourceKeys places a bind source on the person's computer. It returns the
// spellings to compare, and false when the source cannot be placed there, so
// it must be refused: inside Docker's own machine a source is a folder that
// holds Docker's data, not the person's files.
//
// A source can be a drive path of Windows, a path of Docker Desktop that
// stands for a Windows drive (/run/desktop/mnt/host/c/...) or for a macOS
// folder (/host_mnt/...), or a path of the computer itself on Linux and macOS.
// On Windows a path that starts with a slash and is none of those is inside
// Docker's machine.
func (a *Attach) sourceKeys(src string) ([]string, bool) {
	s := strings.ReplaceAll(src, `\`, "/")
	switch {
	case strings.HasPrefix(s, "//"):
		return nil, false // a network share or a device path
	case driveRE.MatchString(s):
		if a.os() != "windows" {
			return nil, false
		}
		return a.hostKeys(src), true
	case strings.HasPrefix(s, "/"):
		c := path.Clean(s)
		if a.os() == "windows" {
			for _, pre := range desktopMounts {
				if rest, ok := strings.CutPrefix(c, pre); ok {
					drive, tail, _ := strings.Cut(rest, "/")
					if len(drive) == 1 && drive[0] < 0x80 {
						return a.hostKeys(drive + ":/" + tail), true
					}
				}
			}
			return nil, false
		}
		if a.os() == "linux" {
			for _, pre := range wslMounts {
				if within(c, strings.TrimSuffix(pre, "/")) {
					return nil, false
				}
			}
		}
		keys := a.hostKeys(src)
		if rest, ok := strings.CutPrefix(c, "/host_mnt"); ok && strings.HasPrefix(rest, "/") {
			keys = append(keys, a.hostKeys(rest)...)
		}
		return keys, true
	}
	return nil, false
}

// placed reports a bind source that can be found on the person's computer.
func (a *Attach) placed(src string) bool {
	_, ok := a.sourceKeys(src)
	return ok
}

// unplacedReason says why a source cannot be checked and what to use instead.
func (a *Attach) unplacedReason(src string) string {
	s := strings.ReplaceAll(src, `\`, "/")
	switch {
	case a.os() == "windows" && strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//"):
		return "Stop mounting " + shown(src) + " into it: it is a folder inside WSL, which Keylatch cannot check. Use a folder on a Windows drive, such as C:\\Users\\you\\project."
	case a.os() == "linux" && slices.ContainsFunc(wslMounts, func(pre string) bool { return within(path.Clean(s), strings.TrimSuffix(pre, "/")) }):
		return "Stop mounting " + shown(src) + " into it: Keylatch inside WSL cannot tell which Windows folder that is. Run keylatch from Windows instead."
	}
	return "Stop mounting " + shown(src) + " into it: Keylatch cannot tell which folder of your computer it is."
}

// whole are folders that are refused as a mount themselves, and below which
// anything is allowed; they hold every user's files or the system's. tree are
// folders refused with everything below them. Both are paths on Linux and macOS.
var (
	whole = []string{"/home", "/Users", "/root", "/etc", "/dev", "/var/root", "/private/etc", "/private/var/root"}
	tree  = []string{"/proc", "/sys", "/boot", "/etc/docker", "/etc/keylatch", "/var/lib/keylatch",
		"/private/etc/docker", "/private/etc/keylatch", "/private/var/lib/keylatch"}
)

// reachesState reports a bind source that is, holds or lies under a folder
// with Keylatch's state, one of the system folders that hold it, or a place
// that cannot be told from one. Links on this computer are followed, so a link
// cannot hide where it leads. Capitals do not matter where file names ignore
// them.
func (a *Attach) reachesState(src string) bool {
	if src == "" {
		return false
	}
	keys, ok := a.sourceKeys(src)
	if !ok {
		return true
	}
	var protected []string
	for _, p := range a.Stack.Protected {
		protected = append(protected, a.hostKeys(p)...)
	}
	for _, k := range keys {
		for _, w := range whole {
			if k == a.slashed(w) {
				return true
			}
		}
		for _, t := range tree {
			if within(k, a.slashed(t)) {
				return true
			}
		}
		for _, pp := range protected {
			if within(k, pp) || within(pp, k) {
				return true
			}
		}
	}
	return false
}

// weakened names the protections Docker applies to a container that are
// switched off for this one.
func (a *Attach) weakened() []string {
	names, _ := a.weakOpts()
	return names
}

// weakOpts returns what is off, in words, and the --security-opt values that turn it off.
func (a *Attach) weakOpts() (names, opts []string) {
	for _, o := range a.info.HostConfig.SecurityOpt {
		k, v, _ := strings.Cut(strings.ToLower(strings.Replace(o, ":", "=", 1)), "=")
		name := ""
		switch {
		case k == "seccomp" && v == "unconfined":
			name = "seccomp"
		case k == "apparmor" && v == "unconfined":
			name = "AppArmor"
		case k == "systempaths" && v == "unconfined":
			name = "the hiding of system files"
		case k == "label" && v == "disable":
			name = "SELinux"
		}
		if name != "" {
			names, opts = append(names, name), append(opts, shown(o))
		}
	}
	return names, opts
}

// reachesDocker reports a path that is the Docker or Podman socket, a folder
// that holds one, or the folder where Docker keeps its volumes.
func reachesDocker(p string) bool {
	if p == "" {
		return false
	}
	p = path.Clean("/" + strings.ReplaceAll(p, `\`, "/"))
	base := path.Base(p)
	switch {
	case strings.HasPrefix(base, "docker.sock"), strings.HasPrefix(base, "podman.sock"), strings.Contains(p, "docker_engine"):
		return true
	case p == "/", p == "/var", p == "/var/run", p == "/run", p == "/run/user", p == "/var/lib", runUserDirRE.MatchString(p),
		p == "/private", p == "/private/var", p == "/private/var/run", p == "/private/var/lib":
		return true
	}
	for _, d := range []string{"/var/lib/docker", "/var/lib/containers", "/var/lib/containerd", "/run/podman", "/run/docker", "/run/containerd",
		"/private/var/lib/docker", "/private/var/lib/containers", "/private/var/run/docker", "/private/var/run/podman"} {
		if within(p, d) {
			return true
		}
	}
	return false
}

// The script's first part finds the user's real home folder, the folder for the
// token and the shell profile. It holds no secret.
const scriptHead = `set -eu
umask 077
pw=$(awk -F: -v u="$(id -u)" '$3 == u { print $6 ":" $7; exit }' /etc/passwd 2>/dev/null || true)
h=${pw%%:*}
s=${pw#*:}
[ -n "$h" ] || h=${HOME:-}
case $h in /*) ;; *) exit 3 ;; esac
[ "$h" != / ] && [ -d "$h" ] || exit 3
h=$(cd "$h" && pwd -P)
[ "$h" != / ] || exit 3
d=$h/.config/keylatch
case $s in */zsh) p=$h/.zshrc ;; */bash) p=$h/.bashrc ;; *) p=$h/.profile ;; esac
`

const (
	beginMark = "# >>> keylatch >>>"
	endMark   = "# <<< keylatch <<<"
	// exitLink is what the install script exits with when a file it must write
	// is a link, or its folder leads out of the user's home.
	exitLink = 5
)

// whereScript prints the home folder and the profile the other scripts use.
func (a *Attach) whereScript() string {
	return scriptHead + `printf '%s\n%s\n' "$h" "$p"
`
}

// installScript reads the pass from standard input into the token file and
// replaces the marked block in the profile. It writes nothing through a link:
// a link would send the pass or the block to a file outside the user's home,
// which can be a file of this computer or of a project.
func (a *Attach) installScript() string {
	addr := a.Stack.Address()
	return scriptHead + `for f in "$h/.config" "$d" "$d/token" "$p"; do
  [ ! -L "$f" ] || exit 5
done
mkdir -p "$d"
r=$(cd "$d" && pwd -P)
case $r in "$h"/*) ;; *) exit 5 ;; esac
rm -f "$d/token.new" "$p.keylatch.new"
( set -C; cat > "$d/token.new" )
mv -f "$d/token.new" "$d/token"
( set -C; : > "$p.keylatch.new" )
if [ -f "$p" ]; then
  if grep -qx '` + beginMark + `' "$p" && grep -qx '` + endMark + `' "$p"; then
    sed '/^` + beginMark + `$/,/^` + endMark + `$/d' "$p" > "$p.keylatch.new"
  else
    cat "$p" > "$p.keylatch.new"
  fi
fi
[ -z "$(tail -c1 "$p.keylatch.new")" ] || echo >> "$p.keylatch.new"
cat >> "$p.keylatch.new" <<'KEYLATCH_BLOCK'
` + beginMark + `
# Added by keylatch. Delete these lines to remove it.
export KEYLATCH_GATEWAY_URL="` + addr + `"
export KEYLATCH_TOKEN_FILE="$HOME/.config/keylatch/token"
export OPENROUTER_BASE_URL="` + addr + `/sdk/openrouter/api/v1"
export OPENROUTER_API_KEY="$(cat "$KEYLATCH_TOKEN_FILE" 2>/dev/null)"
` + endMark + `
KEYLATCH_BLOCK
cat "$p.keylatch.new" > "$p"
rm -f "$p.keylatch.new"
`
}

// readScript prints the token file, and fails when the profile has no block.
func (a *Attach) readScript() string {
	return scriptHead + `grep -qx '` + beginMark + `' "$p" 2>/dev/null || exit 4
cat "$d/token"
`
}

// tryScript sends the same one-token chat request as setup docker, with the
// token from the file. The token
// goes to curl on its standard input, never in an argument.
func (a *Attach) tryScript() string {
	return scriptHead + `command -v curl >/dev/null 2>&1 || exit 127
t=$(cat "$d/token")
printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\ndata = "%s"\n' "$t" '` + strings.ReplaceAll(tryBody, `"`, `\"`) + `' | curl -sS --max-time 30 -o /dev/null -w '%{http_code}' --config - '` + a.Stack.Address() + chatPath + `'
`
}

const (
	// maxReply is the most a script may print. A pass is under a kilobyte.
	maxReply = 4096
	// execTimeout is how long a script may run. What runs in the container is
	// not trusted to finish.
	execTimeout = 60 * time.Second
)

var (
	errTooLong = errors.New("the container printed more than expected")
	pathLineRE = regexp.MustCompile(`^/[^\x00-\x1f]{1,999}$`)
	codeRE     = regexp.MustCompile(`^[0-9]{3}$`)
)

func (a *Attach) exec(ctx context.Context, stdin []byte, script string) ([]byte, error) {
	u, err := a.user()
	if err != nil {
		return nil, err
	}
	args := []string{"exec", "-i"}
	if u != "" {
		args = append(args, "--user", u)
	}
	args = append(args, a.info.ID, "sh", "-c", script)
	var in io.Reader
	if stdin != nil {
		in = bytes.NewReader(stdin)
	}
	ctx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()
	out, err := a.Stack.Docker.Output(ctx, in, args...)
	if err == nil && len(out) > maxReply {
		clear(out)
		return nil, errTooLong
	}
	return out, err
}

// scriptFailed turns a failed script into the error to show.
func (a *Attach) scriptFailed(err error) error {
	var n *onboarding.NextStepError
	if errors.As(err, &n) {
		return err
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == exitLink {
		return a.fail(onboarding.ErrContainerLink, nil)
	}
	return a.fail(onboarding.ErrContainerDeliver, err)
}

// where asks the container where the pass and the block would go.
func (a *Attach) where(ctx context.Context) (home, profile string, err error) {
	out, err := a.exec(ctx, nil, a.whereScript())
	if err != nil {
		return "", "", a.scriptFailed(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != 2 || !pathLineRE.MatchString(lines[0]) || !pathLineRE.MatchString(lines[1]) {
		return "", "", a.fail(onboarding.ErrContainerDeliver, nil)
	}
	return path.Clean(lines[0]), path.Clean(lines[1]), nil
}

// hostFolders refuses a container where the pass or the block would land in a
// folder of this computer: a bind mount on the user's home, on the folder for
// the token or on the profile.
func (a *Attach) hostFolders(ctx context.Context) error {
	home, profile, err := a.where(ctx)
	if err != nil {
		return err
	}
	dir := home + "/.config/keylatch"
	for _, m := range a.info.Mounts {
		if m.Type == "volume" || m.Type == "tmpfs" {
			continue
		}
		dest := path.Clean("/" + m.Destination)
		if within(dir, dest) || within(dest, dir) || within(profile, dest) || within(dest, profile) {
			return a.failWith(onboarding.ErrContainerHostFolder, "Stop mounting "+shown(m.Source)+" at "+shown(m.Destination)+".")
		}
	}
	return nil
}

// found fails when no container has been found yet. The plan finds the
// container before it connects it, so this guards a caller that skips that.
func (a *Attach) found() error {
	if a.info == nil {
		return a.fail(onboarding.ErrContainerNone, nil)
	}
	return nil
}

func (a *Attach) joined() bool {
	_, ok := a.info.NetworkSettings.Networks[a.Stack.Network()]
	return ok
}

var nameChars = regexp.MustCompile(`[^a-z0-9]+`)

// Actor names the pass of this container, so it can be revoked alone. It is
// the same after the container is rebuilt: it comes from the folder of a dev
// container, or from the name of the container.
func (a *Attach) Actor() string {
	key, base := "agent:"+strings.TrimPrefix(a.info.Name, "/"), strings.TrimPrefix(a.info.Name, "/")
	if a.folder != "" {
		key, base = "folder:"+a.folder, baseOf(a.folder)
	}
	base = strings.Trim(nameChars.ReplaceAllString(strings.ToLower(base), "-"), "-")
	if len(base) > 24 {
		base = strings.Trim(base[:24], "-")
	}
	if base == "" {
		base = "container"
	}
	sum := sha256.Sum256([]byte(key))
	return "docker-" + base + "-" + hex.EncodeToString(sum[:4])
}

func (a *Attach) passFile() string { return "t/" + a.Actor() }

// Describe says which container it is, so the person can see that it is the
// one they mean.
func (a *Attach) Describe() string {
	return fmt.Sprintf("container %q, image %q, id %s", strings.TrimPrefix(a.info.Name, "/"), a.info.Config.Image, a.info.ID[:12])
}

// PassCreate makes the pass of this container.
func (a *Attach) PassCreate(ctx context.Context) error {
	if err := a.found(); err != nil {
		return err
	}
	return a.Stack.CreatePassFor(ctx, a.Actor())
}

// PassLive checks that the pass of this container is valid.
func (a *Attach) PassLive(ctx context.Context) error {
	if err := a.found(); err != nil {
		return err
	}
	return a.Stack.PassLiveFor(ctx, a.Actor())
}

// FolderChecked fails while the dev container was found by a label for a
// folder above the one the person is in, and the person has not said yes.
func (a *Attach) FolderChecked(context.Context) error {
	if err := a.found(); err != nil {
		return err
	}
	if a.folder != "" && !a.exact && !a.confirmed {
		return a.fail(onboarding.ErrContainerFolder, nil)
	}
	return nil
}

func yes(answer string) bool { return strings.EqualFold(strings.TrimSpace(answer), "yes") }

// ConfirmFolder asks whether this dev container is the right one.
func (a *Attach) ConfirmFolder(ctx context.Context, ask onboarding.Asker) error {
	got, err := ask.Ask(ctx, fmt.Sprintf("This dev container belongs to the folder %s, not to this one.\nType \"yes\" to connect it", a.folder), nil)
	if err != nil {
		return err
	}
	if !yes(got) {
		return a.fail(onboarding.ErrContainerDeclined, nil)
	}
	a.confirmed = true
	return nil
}

// Protected fails while Docker's own protection is off for the container and
// the person has not said yes.
func (a *Attach) Protected(context.Context) error {
	if err := a.found(); err != nil {
		return err
	}
	if names, opts := a.weakOpts(); len(names) > 0 && !a.accepted {
		return a.failWith(onboarding.ErrContainerWeak, "It was started with --security-opt "+strings.Join(opts, " and --security-opt ")+".")
	}
	return nil
}

// ConfirmWeak tells the person which protection is off and asks.
func (a *Attach) ConfirmWeak(ctx context.Context, ask onboarding.Asker) error {
	got, err := ask.Ask(ctx, fmt.Sprintf("Docker's safety checks are turned off for this container (%s), so a program in it can break out of it more easily.\nType \"yes\" to connect it anyway", strings.Join(a.weakened(), ", ")), nil)
	if err != nil {
		return err
	}
	if !yes(got) {
		_, opts := a.weakOpts()
		return a.failWith(onboarding.ErrContainerDeclined, "To connect it without a question, start it without --security-opt "+strings.Join(opts, " and --security-opt ")+".")
	}
	a.accepted = true
	return nil
}

// Connected checks that the container is on the agents' network and holds the
// current pass and the profile block.
func (a *Attach) Connected(ctx context.Context) error {
	if err := a.found(); err != nil {
		return err
	}
	if !a.joined() {
		return a.fail(onboarding.ErrContainerConnect, nil)
	}
	if err := a.hostFolders(ctx); err != nil {
		return err
	}
	want, err := a.Stack.readPass(ctx, a.passFile())
	if err != nil {
		return onboarding.ErrDockerNoToken.With(err)
	}
	defer clear(want)
	got, err := a.exec(ctx, nil, a.readScript())
	if err != nil {
		return a.scriptFailed(err)
	}
	defer clear(got)
	if !bytes.Equal(bytes.TrimSpace(got), want) {
		return a.fail(onboarding.ErrContainerDeliver, nil)
	}
	return nil
}

// Connect joins the container to the network and puts the pass and the block
// in the container.
func (a *Attach) Connect(ctx context.Context) error {
	if err := a.found(); err != nil {
		return err
	}
	if !a.joined() {
		if _, err := a.Stack.Docker.Output(ctx, nil, "network", "connect", a.Stack.Network(), a.info.ID); err != nil {
			return a.fail(onboarding.ErrContainerConnect, err)
		}
		if err := a.inspect(ctx); err != nil {
			return err
		}
	}
	if err := a.hostFolders(ctx); err != nil {
		return err
	}
	tok, err := a.Stack.readPass(ctx, a.passFile())
	if err != nil {
		return onboarding.ErrDockerNoToken.With(err)
	}
	defer clear(tok)
	// A pass is letters, digits, dots, dashes and underscores; anything else
	// could break out of the line the container's curl reads it from.
	if len(tok) == 0 || !passRE.Match(tok) {
		return onboarding.ErrDockerNoToken
	}
	in := append(append([]byte{}, tok...), '\n')
	defer clear(in)
	if _, err := a.exec(ctx, in, a.installScript()); err != nil {
		return a.scriptFailed(err)
	}
	return nil
}

// Try sends one request through the gateway from inside the container, with
// the pass from the file the container's user reads, and then asks the gateway
// from a container of Keylatch's own whether it accepts that pass. What the
// container prints is only what it says: the second request is what Keylatch
// sees for itself.
func (a *Attach) Try(ctx context.Context) error {
	if err := a.found(); err != nil {
		return err
	}
	out, err := a.exec(ctx, nil, a.tryScript())
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 127 {
			return a.fail(onboarding.ErrContainerNoCurl, nil)
		}
		return a.fail(onboarding.ErrDockerTryFailed, err)
	}
	if code := strings.TrimSpace(string(out)); !codeRE.MatchString(code) || code != "200" {
		return a.fail(onboarding.ErrDockerTryFailed, errors.New("the container reported a failure"))
	}
	if err := a.Stack.try(ctx, a.passFile()); err != nil {
		var n *onboarding.NextStepError
		if errors.As(err, &n) && n.Next == "keylatch setup docker" {
			return a.fail(n, n.Cause)
		}
		return err
	}
	return nil
}

// Ready checks that the gateway from setup docker is set up and running, so
// its address is known.
func (a *Attach) Ready(ctx context.Context) error {
	if _, err := a.Stack.Vault(ctx); err != nil {
		return a.fail(onboarding.ErrAttachGateway, err)
	}
	if err := a.Stack.Running(ctx); err != nil {
		return a.fail(onboarding.ErrAttachGateway, err)
	}
	return nil
}

// PassExpires is when the pass of this container stops working.
func (a *Attach) PassExpires(ctx context.Context) (time.Time, error) {
	if err := a.found(); err != nil {
		return time.Time{}, err
	}
	tok, err := a.Stack.readPass(ctx, a.passFile())
	if err != nil {
		return time.Time{}, err
	}
	defer clear(tok)
	return expiry(tok)
}

// RuntimeDataFolders are the folders where the container runtime of this
// computer keeps its data, volumes included: Keylatch's login volume is in
// them. A container that mounts one, a folder above it or one below it can read
// that volume. home and the environment are those of the person; goos picks the
// layout of the system.
func RuntimeDataFolders(goos, home string, env func(string) string) []string {
	var out []string
	add := func(base string, rel ...string) {
		if base == "" {
			return
		}
		for _, r := range rel {
			out = append(out, base+"/"+r)
		}
	}
	switch goos {
	case "windows":
		sep := func(p string) string { return strings.ReplaceAll(p, `\`, "/") }
		add(sep(env("LOCALAPPDATA")), "Docker")
		add(sep(env("APPDATA")), "Docker", "Docker Desktop")
		add(sep(env("ProgramData")), "DockerDesktop", "Docker")
		add(sep(home), ".docker", ".rd", ".lima", ".local/share/containers")
		return out
	case "darwin":
		add(home, "Library/Containers/com.docker.docker", "Library/Group Containers/group.com.docker",
			"Library/Group Containers/HUAQ24HBR6.dev.orbstack", "Library/Application Support/rancher-desktop",
			"Library/Application Support/Docker Desktop", ".colima", ".orbstack", ".rd", ".lima")
	}
	data := env("XDG_DATA_HOME")
	if data == "" && home != "" {
		data = home + "/.local/share"
	}
	add(data, "docker", "containers")
	add(home, ".local/share/docker", ".local/share/containers", ".local/share/rancher-desktop", ".docker")
	return out
}
