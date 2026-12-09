package dockersetup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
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
// computer or other containers, not only itself. SYS_PTRACE and NET_ADMIN are
// not here: dev container templates add them, and without the host's process
// or network space they stay inside the container.
var riskyCaps = map[string]bool{
	"ALL": true, "SYS_ADMIN": true, "SYS_MODULE": true, "SYS_RAWIO": true, "SYS_BOOT": true,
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
		Env    []string
		Labels map[string]string
	}
	HostConfig struct {
		Privileged  bool
		PidMode     string
		NetworkMode string
		IpcMode     string
		UsernsMode  string
		CapAdd      []string
		Devices     []json.RawMessage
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

type candidate struct{ id, name, folder string }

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
			a.ref, a.title = a.Agent, `the container "`+a.Agent+`"`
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
			return nil
		}
	}
	return a.fail(onboarding.ErrDevContainerSeveral, nil)
}

func (a *Attach) use(c candidate) {
	a.ref = c.id
	a.title = `the dev container for "` + filepath.Base(c.folder) + `"`
}

// lookup lists the running containers that carry the folder label and keeps
// those whose folder holds the person's folder, the deepest one first.
func (a *Attach) lookup(ctx context.Context) error {
	out, err := a.Stack.Docker.Output(ctx, nil, "ps", "--no-trunc", "--filter", "label="+FolderLabel,
		"--format", "{{.ID}}\t{{.Names}}\t{{.Label \""+FolderLabel+"\"}}")
	if err != nil {
		return onboarding.ErrDockerStopped.With(err)
	}
	here := []string{filepath.Clean(a.Folder)}
	if real, err := filepath.EvalSymlinks(a.Folder); err == nil {
		here = append(here, real)
	}
	best := -1
	a.cands = nil
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.SplitN(line, "\t", 3)
		if len(f) != 3 || !containerIDRE.MatchString(f[0]) {
			continue
		}
		folder := filepath.Clean(f[2])
		depth := -1
		for _, h := range here {
			if within(h, folder) && len(folder) > depth {
				depth = len(folder)
			}
		}
		if depth < 0 || depth < best {
			continue
		}
		if depth > best {
			best, a.cands = depth, nil
		}
		a.cands = append(a.cands, candidate{id: f[0], name: strings.TrimPrefix(strings.Split(f[1], ",")[0], "/"), folder: folder})
	}
	return nil
}

// within reports whether p is dir or lies under it.
func within(p, dir string) bool {
	if p == dir {
		return true
	}
	return strings.HasPrefix(p, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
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
	if a.controlsDocker(&in) {
		return a.fail(onboarding.ErrContainerControlsDocker, nil)
	}
	a.ref, a.info = in.ID, &in
	return nil
}

// controlsDocker reports a container that can start, read or change other
// containers or the computer, so Keylatch cannot keep its keys from it.
func (a *Attach) controlsDocker(in *inspected) bool {
	h := &in.HostConfig
	if h.Privileged || h.PidMode == "host" || h.NetworkMode == "host" || h.IpcMode == "host" ||
		h.UsernsMode == "host" || strings.HasPrefix(h.PidMode, "container:") || len(h.Devices) > 0 {
		return true
	}
	for _, c := range h.CapAdd {
		if riskyCaps[strings.TrimPrefix(strings.ToUpper(c), "CAP_")] {
			return true
		}
	}
	for _, e := range in.Config.Env {
		if strings.HasPrefix(e, "DOCKER_HOST=") {
			return true
		}
	}
	l := in.Config.Labels
	if l["com.docker.compose.project"] == a.Stack.Project && l["com.docker.compose.service"] == service {
		return true
	}
	for _, m := range in.Mounts {
		// A named volume's source is a folder Docker made under its own; only a bind names a path of the person's.
		if m.Name == a.Stack.volume("secrets") || (m.Type != "volume" && reachesDocker(m.Source)) || reachesDocker(m.Destination) {
			return true
		}
	}
	return false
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
	case p == "/", p == "/var", p == "/var/run", p == "/run", p == "/run/user", p == "/var/lib", runUserDirRE.MatchString(p):
		return true
	}
	return within(p, "/var/lib/docker") || within(p, "/var/lib/containers") || within(p, "/run/podman") || within(p, "/run/docker")
}

// The script's first part finds the user's home folder, the folder for the
// token and the shell profile. It holds no secret.
const scriptHead = `set -eu
umask 077
pw=$(awk -F: -v u="$(id -u)" '$3 == u { print $6 ":" $7; exit }' /etc/passwd 2>/dev/null || true)
h=${pw%%:*}
s=${pw#*:}
[ -n "$h" ] || h=${HOME:-}
case $h in /*) ;; *) exit 3 ;; esac
[ "$h" != / ] && [ -d "$h" ] || exit 3
d=$h/.config/keylatch
case $s in */zsh) p=$h/.zshrc ;; */bash) p=$h/.bashrc ;; *) p=$h/.profile ;; esac
`

const (
	beginMark = "# >>> keylatch >>>"
	endMark   = "# <<< keylatch <<<"
)

// installScript reads the pass from standard input into the token file and
// replaces the marked block in the profile.
func (a *Attach) installScript() string {
	addr := a.Stack.Address()
	return scriptHead + `mkdir -p "$d"
cat > "$d/token.new"
mv -f "$d/token.new" "$d/token"
: > "$p.keylatch.new"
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

// tryScript sends the test request with the token from the file. The token
// goes to curl on its standard input, never in an argument.
func (a *Attach) tryScript() string {
	return scriptHead + `command -v curl >/dev/null 2>&1 || exit 127
t=$(cat "$d/token")
printf 'header = "Authorization: Bearer %s"\n' "$t" | curl -sS --max-time 30 -o /dev/null -w '%{http_code}' --config - '` + a.Stack.Address() + tryPath + `'
`
}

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
	return a.Stack.Docker.Output(ctx, in, args...)
}

func (a *Attach) joined() bool {
	_, ok := a.info.NetworkSettings.Networks[a.Stack.Network()]
	return ok
}

// Connected checks that the container is on the agents' network and holds the
// current pass and the profile block.
func (a *Attach) Connected(ctx context.Context) error {
	if !a.joined() {
		return a.fail(onboarding.ErrContainerConnect, nil)
	}
	want, err := a.Stack.readPass(ctx)
	if err != nil {
		return onboarding.ErrDockerNoToken.With(err)
	}
	defer clear(want)
	got, err := a.exec(ctx, nil, a.readScript())
	if err != nil {
		var n *onboarding.NextStepError
		if errors.As(err, &n) {
			return err
		}
		return a.fail(onboarding.ErrContainerDeliver, err)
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
	if !a.joined() {
		if _, err := a.Stack.Docker.Output(ctx, nil, "network", "connect", a.Stack.Network(), a.info.ID); err != nil {
			return a.fail(onboarding.ErrContainerConnect, err)
		}
		if err := a.inspect(ctx); err != nil {
			return err
		}
	}
	tok, err := a.Stack.readPass(ctx)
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
		var n *onboarding.NextStepError
		if errors.As(err, &n) {
			return err
		}
		return a.fail(onboarding.ErrContainerDeliver, err)
	}
	return nil
}

// Try sends one request through the gateway from inside the container, with
// the pass from the file the container's user reads.
func (a *Attach) Try(ctx context.Context) error {
	out, err := a.exec(ctx, nil, a.tryScript())
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 127 {
			return a.fail(onboarding.ErrContainerNoCurl, nil)
		}
		return a.fail(onboarding.ErrDockerTryFailed, err)
	}
	if code := strings.TrimSpace(string(out)); code != "200" {
		return a.fail(onboarding.ErrDockerTryFailed, fmt.Errorf("status %s", code))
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

// PassExpires is when the pass in the volume stops working.
func (a *Attach) PassExpires(ctx context.Context) (time.Time, error) {
	tok, err := a.Stack.readPass(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer clear(tok)
	return expiry(tok)
}
