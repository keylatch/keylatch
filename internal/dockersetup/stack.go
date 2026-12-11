package dockersetup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/onboarding"
)

// The vaults a gateway container can log in to.
const (
	Bitwarden = "bitwarden"
	OnePass   = "1password"
)

// DefaultProbeImage sends the test request from a container of its own, on the
// same network as the agents. Pinned by digest.
const DefaultProbeImage = "docker.io/curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69"

// containerUID owns the files the gateway container reads and writes.
const containerUID = 65532

// PassTerms says how long a pass works, as the screens and the help say it.
const PassTerms = "The pass keeps working while it is used, for up to 30 days. It ends after an hour unused; running the command again renews it."

const (
	service    = "keylatch"
	secretsDir = "/secrets"
	tokensDir  = "/tokens"
	readyFile  = "ready"
	passFile   = "t/agent"
	port       = "7878"
	passActor  = "docker-agents"
	passTTL    = "1h"
	passRenew  = "720h"
	// minLife is the least time a pass must have left to be reused.
	minLife = 10 * time.Minute
)

// Stack is the gateway in Docker: where its recipe is written, what it is
// called and how to reach docker.
type Stack struct {
	// Dir holds the recipe. It never holds a secret.
	Dir string
	// Project names the Docker resources: the network, the volumes and the container.
	Project string
	// Image is the Keylatch image to run.
	Image string
	// ProbeImage sends the test request. Empty means DefaultProbeImage.
	ProbeImage string
	Docker     Runner
	// OS is the system whose rules apply to the docker program. Empty means this one.
	OS string
	// ProgramFiles are the folders of Windows where installed programs live.
	// Empty means the usual two.
	ProgramFiles []string
	// ConfirmedProgram is a docker program the person has said to use.
	ConfirmedProgram string
	// Protected lists folders of this computer that hold Keylatch's own state.
	// A container that mounts one, or a folder above or below one, is refused.
	Protected []string
	// DockerHost is the DOCKER_HOST of the person's environment, if any.
	DockerHost string
	// RuntimeDir is the person's XDG_RUNTIME_DIR, where their own Docker or
	// Podman socket lives.
	RuntimeDir string
	// HomeDir is the person's home, where Docker Desktop and its kin put a socket.
	HomeDir string
	// ConfirmedHost is a Docker host the person has said to use.
	ConfirmedHost string
	// UID and Owner say who this user is and who owns a socket. Nil means the
	// real ones.
	UID   func() int
	Owner func(path string) (int, error)
	// ExtraFile is one more compose file, used only by the end-to-end test.
	ExtraFile string
	// Addrs lists the addresses of this computer's network interfaces.
	Addrs func() ([]netip.Prefix, error)
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	vault   string
	subnet  netip.Prefix
	written bool
}

func (s *Stack) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Stack) volume(name string) string { return s.Project + "-" + name }

// Network is the Docker network the gateway and its agents share.
func (s *Stack) Network() string { return s.Project + "_agents" }

func (s *Stack) gatewayIP() netip.Addr { return s.subnet.Addr().Next().Next() }

// Address is where a container on the network reaches the gateway.
func (s *Stack) Address() string { return "http://" + net.JoinHostPort(s.gatewayIP().String(), port) }

// PassVolume and PassFile say where the agents' pass is kept.
func (s *Stack) PassVolume() string { return s.volume("tokens") }

// PassFile is the path of the pass inside its volume.
func (s *Stack) PassFile() string { return passFile }

// Preflight checks that Docker runs and is new enough.
func (s *Stack) Preflight(ctx context.Context) error {
	out, err := s.Docker.Output(ctx, nil, "version", "--format", "{{.Server.APIVersion}}")
	if err != nil {
		if notInstalled(err) {
			return onboarding.ErrDockerMissing
		}
		return onboarding.ErrDockerStopped.With(err)
	}
	// Docker Engine 25 speaks API 1.44; Podman's Docker-compatible service says the same.
	if !atLeast(string(out), 1, 44, 0) {
		return onboarding.ErrDockerOld.With(fmt.Errorf("API %s", strings.TrimSpace(string(out))))
	}
	out, err = s.Docker.Output(ctx, nil, "compose", "version", "--short")
	if err != nil || !atLeast(string(out), 2, 20, 2) {
		return onboarding.ErrDockerOld.With(err)
	}
	return nil
}

// atLeast reports whether version, such as "v2.20.2" or "25.0.1-rc.1", is at
// least major.minor.patch.
func atLeast(version string, major, minor, patch int) bool {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	v, _, _ = strings.Cut(v, "-")
	v, _, _ = strings.Cut(v, "+")
	parts := strings.Split(v, ".")
	got := [3]int{}
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return false
		}
		got[i] = n
	}
	want := [3]int{major, minor, patch}
	for i := range got {
		if got[i] != want[i] {
			return got[i] > want[i]
		}
	}
	return true
}

func (s *Stack) probe() string {
	if s.ProbeImage != "" {
		return s.ProbeImage
	}
	return DefaultProbeImage
}

func (s *Stack) images() []string { return []string{s.Image, s.probe()} }

// Downloaded checks that the images are on this computer.
func (s *Stack) Downloaded(ctx context.Context) error {
	for _, img := range s.images() {
		if _, err := s.Docker.Output(ctx, nil, "image", "inspect", "--format", "{{.Id}}", img); err != nil {
			return onboarding.ErrDockerImage.With(err)
		}
	}
	return nil
}

// Download pulls the images that are missing.
func (s *Stack) Download(ctx context.Context) error {
	for _, img := range s.images() {
		if _, err := s.Docker.Output(ctx, nil, "image", "inspect", "--format", "{{.Id}}", img); err == nil {
			continue
		}
		if _, err := s.Docker.Output(ctx, nil, "pull", "--quiet", img); err != nil {
			return onboarding.ErrDockerImage.With(err)
		}
	}
	return nil
}

// Vault returns the vault the login in the secrets volume is for, or an error
// when no login was stored and tried.
func (s *Stack) Vault(ctx context.Context) (string, error) {
	data, err := s.copyOut(ctx, s.volume("secrets"), secretsDir, readyFile)
	if err != nil {
		if errors.Is(err, errNotThere) {
			return "", onboarding.ErrDockerVaultLogin.With(err)
		}
		return "", onboarding.ErrCannotCheck.With(err)
	}
	v := strings.TrimSpace(string(data))
	if v != Bitwarden && v != OnePass {
		return "", onboarding.ErrDockerVaultLogin
	}
	s.vault = v
	return v, nil
}

// StoreLogin puts the vault login in the secrets volume, where only the gateway
// container reads it, and signs in once to set the gateway up. Only a login that
// worked is marked as ready, so a wrong one is asked for again. login maps file
// names to values; the identity that wraps Keylatch's own keys is made here.
func (s *Stack) StoreLogin(ctx context.Context, vault string, login map[string][]byte) error {
	if vault != Bitwarden && vault != OnePass {
		return onboarding.ErrVaultUnknown
	}
	s.vault, s.written = vault, false
	if err := s.ensureVolumes(ctx); err != nil {
		return err
	}
	identity := make([]byte, 32)
	if _, err := randRead(identity); err != nil {
		return err
	}
	files := []entry{{name: "keylatch_age_identity", data: identity, mode: 0o400}}
	for name, v := range login {
		files = append(files, entry{name: name, data: v, mode: 0o400})
	}
	err := s.copyIn(ctx, s.volume("secrets"), secretsDir, files)
	clear(identity)
	if err != nil {
		return onboarding.ErrDockerVaultLogin.With(err)
	}
	if _, err := s.inGateway(ctx, nil, "setup", "--vault", vault, "--broker=no", "--yes"); err != nil {
		return onboarding.ErrDockerVaultLogin.With(err)
	}
	return s.copyIn(ctx, s.volume("secrets"), secretsDir, []entry{{name: readyFile, data: []byte(vault), mode: 0o400}})
}

// Connected checks that the gateway has a connection to OpenRouter.
func (s *Stack) Connected(ctx context.Context) error {
	out, err := s.inGateway(ctx, nil, "connection", "list", "--json")
	if err != nil {
		return onboarding.ErrCannotCheck.With(err)
	}
	if !bytes.Contains(out, []byte(`"openrouter"`)) {
		return onboarding.ErrKeyRequired
	}
	return nil
}

// Connect stores the OpenRouter key in the person's vault. The key goes in on
// standard input.
func (s *Stack) Connect(ctx context.Context, key []byte) error {
	if _, err := s.inGateway(ctx, bytes.NewReader(key), "connection", "add", "openrouter", "-f", "api_key=@-"); err != nil {
		return onboarding.ErrDockerKeyRejected.With(err)
	}
	if s.running(ctx) {
		// The gateway reads its connections when it starts.
		if _, err := s.compose(ctx, nil, "restart", service); err != nil {
			return s.startError(err)
		}
	}
	return nil
}

// Running checks that the gateway container is healthy.
func (s *Stack) Running(ctx context.Context) error {
	id := s.containerID(ctx)
	if id == "" {
		return onboarding.ErrDockerStart
	}
	out, err := s.Docker.Output(ctx, nil, "inspect", "--format", "{{.State.Health.Status}}", id)
	if err != nil || strings.TrimSpace(string(out)) != "healthy" {
		return s.startError(err)
	}
	if s.vault == Bitwarden {
		// A container made from an older image is replaced, so a new release
		// does not keep running the old one.
		img, err := s.Docker.Output(ctx, nil, "inspect", "--format", "{{.Config.Image}}", id)
		if err != nil || strings.TrimSpace(string(img)) != s.Image {
			return s.startError(err)
		}
	}
	return nil
}

// Start starts the gateway and waits until it is healthy.
func (s *Stack) Start(ctx context.Context) error {
	if err := s.ensureVolumes(ctx); err != nil {
		return err
	}
	args := []string{"up", "--detach", "--wait"}
	if s.vault == OnePass {
		args = append(args, "--build")
	}
	if _, err := s.compose(ctx, nil, args...); err != nil {
		return s.startError(err)
	}
	return nil
}

var actorRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// PassLive checks that the agents' pass exists, has time left by what it says
// of itself, and is accepted by the gateway. The gateway has the last word: a
// pass unused for an hour is over whatever its claims say.
func (s *Stack) PassLive(ctx context.Context) error { return s.passLive(ctx, passFile) }

// PassLiveFor checks the pass of one actor.
func (s *Stack) PassLiveFor(ctx context.Context, actor string) error {
	return s.passLive(ctx, "t/"+actor)
}

func (s *Stack) passLive(ctx context.Context, file string) error {
	tok, err := s.readPass(ctx, file)
	if err != nil {
		if errors.Is(err, errNotThere) {
			return onboarding.ErrDockerNoToken.With(err)
		}
		return onboarding.ErrCannotCheck.With(err)
	}
	defer clear(tok)
	end, err := expiry(tok)
	if err != nil || end.Sub(s.now()) < minLife {
		return onboarding.ErrDockerNoToken.With(err)
	}
	status, code, err := s.request(ctx, tok, "GET", modelsPath, "")
	if err != nil {
		return onboarding.ErrCannotCheck.With(err)
	}
	if tokenRefused(status, code) {
		return onboarding.ErrDockerNoToken
	}
	return nil
}

// CreatePass makes the pass in the gateway container. The container asks the
// person to type "yes" on the person's own terminal.
func (s *Stack) CreatePass(ctx context.Context) error { return s.createPass(ctx, passActor, passFile) }

// CreatePassFor makes a pass of its own for one actor, so it can be revoked
// alone. The actor must be a name made of lower-case letters, digits, dots,
// dashes and underscores.
func (s *Stack) CreatePassFor(ctx context.Context, actor string) error {
	if !actorRE.MatchString(actor) {
		return onboarding.ErrDockerNoToken
	}
	return s.createPass(ctx, actor, "t/"+actor)
}

func (s *Stack) createPass(ctx context.Context, actor, file string) error {
	args := append(s.composeArgs(), "exec", service, "/keylatch", "gateway", "token", "create", actor,
		"--allow", "openrouter.models.list", "--allow", "openrouter.chat.completion",
		"--ttl", passTTL, "--renewable-for", passRenew, "--quiet", "--out", tokensDir+"/"+file)
	if err := s.Docker.Terminal(ctx, args...); err != nil {
		return onboarding.ErrDockerNoToken.With(err)
	}
	return nil
}

// Try sends the smallest chat request OpenRouter will answer, through the
// gateway, from a container of its own on the agents' network, calling the
// gateway by its address. Only a request that needs the key proves it: the list
// of models is public. The pass goes in on standard input.
func (s *Stack) Try(ctx context.Context) error { return s.try(ctx, passFile) }

func (s *Stack) try(ctx context.Context, file string) error {
	tok, err := s.readPass(ctx, file)
	if err != nil {
		return onboarding.ErrDockerNoToken.With(err)
	}
	defer clear(tok)
	status, code, err := s.request(ctx, tok, "POST", chatPath, tryBody)
	if err != nil {
		return s.tryError(0, "", err)
	}
	if status == 200 {
		return nil
	}
	return s.tryError(status, code, nil)
}

const (
	modelsPath = "/sdk/openrouter/api/v1/models"
	chatPath   = "/sdk/openrouter/api/v1/chat/completions"
	tryBody    = `{"model":"openrouter/auto","messages":[{"role":"user","content":"Say ok."}],"max_tokens":1}`
)

var gatewayCodeRE = regexp.MustCompile(`^\s*\{\s*"error"\s*:\s*"([a-z_]+)"`)

// request sends one request to the gateway from a throwaway container and
// returns the status and the gateway's own error code, if the reply has one.
func (s *Stack) request(ctx context.Context, tok []byte, method, path, body string) (int, string, error) {
	if err := s.writeRecipe(ctx); err != nil {
		return 0, "", err
	}
	if bytes.ContainsAny(tok, "\"\\\r\n") {
		return 0, "", errors.New("the pass has characters it should not")
	}
	cfg := append(append([]byte(`header = "Authorization: Bearer `), tok...), '"', '\n')
	if body != "" {
		cfg = append(cfg, "header = \"Content-Type: application/json\"\ndata = \""+strings.ReplaceAll(body, `"`, `\"`)+"\"\n"...)
	}
	defer clear(cfg)
	out, err := s.Docker.Output(ctx, bytes.NewReader(cfg), "run", "--rm", "-i", "--network", s.Network(),
		"--read-only", "--cap-drop", "ALL", "--pids-limit", "64", "--security-opt", "no-new-privileges:true", s.probe(),
		"-sS", "--max-time", "60", "-X", method, "-w", "\n%{http_code}", "--config", "-", s.Address()+path)
	if err != nil {
		return 0, "", err
	}
	text := strings.TrimSpace(string(out))
	i := strings.LastIndex(text, "\n")
	status, _ := strconv.Atoi(strings.TrimSpace(text[i+1:]))
	var code string
	if i > 0 {
		if m := gatewayCodeRE.FindStringSubmatch(text[:i]); m != nil {
			code = m[1]
		}
	}
	return status, code, nil
}

// tokenRefused reports a reply in which the gateway itself turned the pass away.
func tokenRefused(status int, code string) bool {
	if status != 401 && status != 403 {
		return false
	}
	return strings.HasPrefix(code, "token_") || code == "missing_token" || code == "capability_mismatch" || code == "fd_nonce_mismatch"
}

func (s *Stack) composeCommand(args string) string {
	return "docker compose --project-name " + quoteArg(s.Project) + " --project-directory " + quoteArg(s.Dir) +
		" --file " + quoteArg(joinFor(s.Dir, "compose.yaml")) + " " + args
}

// joinFor joins a folder and a file name the way the person's system writes
// paths, so a command shown to the person uses the system's own separator.
func joinFor(dir, name string) string {
	if goos == "windows" {
		return strings.TrimRight(dir, `\/`) + `\` + name
	}
	return strings.TrimRight(dir, "/") + "/" + name
}

// goos is the system the commands are written for. Tests change it.
var goos = runtime.GOOS

// quoteArg quotes a word for a person to paste: in single quotes, which a
// POSIX shell and PowerShell both take literally, with a quote inside doubled
// for PowerShell and closed and reopened for a POSIX shell.
func quoteArg(a string) string {
	if a != "" && strings.Trim(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:=@%+-") == "" {
		return a
	}
	if goos == "windows" {
		return "'" + strings.ReplaceAll(a, "'", "''") + "'"
	}
	return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
}

// startError is a failure to start with the command that shows the log.
func (s *Stack) startError(cause error) error {
	e := *onboarding.ErrDockerStart
	e.Next = s.composeCommand("logs " + service)
	return e.With(cause)
}

// tryError says why the test request failed and what to do about it.
func (s *Stack) tryError(status int, code string, cause error) error {
	e := *onboarding.ErrDockerTryFailed
	switch {
	case cause != nil:
		e.Message = "The test request could not be sent. Docker may be out of resources or offline."
	case tokenRefused(status, code):
		e.Message = "The gateway turned the pass away (" + code + "). Run this again to make a new one."
	case status == 401 || status == 403:
		e.Message = "OpenRouter did not accept the key. Replace it, then run this again."
		e.Next = s.composeCommand("exec --interactive " + service + " /keylatch connection add openrouter")
	case status == 402:
		e.Message = "OpenRouter says the account has no credit left. Add credit on openrouter.ai, then run this again."
	case status == 429:
		e.Message = "OpenRouter is slowing requests down. Wait a minute, then run this again."
	case status >= 500 || status == 0:
		e.Message = "OpenRouter or the gateway did not answer (status " + strconv.Itoa(status) + "). Look at the log, then run this again."
		e.Next = s.composeCommand("logs " + service)
	default:
		e.Message = "The gateway answered with status " + strconv.Itoa(status) + ", not success. Look at the log."
		e.Next = s.composeCommand("logs " + service)
	}
	return e.With(cause)
}

func (s *Stack) readPass(ctx context.Context, file string) ([]byte, error) {
	tok, err := s.copyOut(ctx, s.volume("tokens"), tokensDir, file)
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(tok), nil
}

// expiry reads from a token, without checking its signature, the latest time
// it can still work: its expiry, or the end of its renewal when it has one. The
// gateway checks the token.
func expiry(tok []byte) (time.Time, error) {
	parts := strings.Split(string(tok), ".")
	if len(parts) != 3 {
		return time.Time{}, errors.New("not a token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, err
	}
	var c struct {
		Exp        int64 `json:"exp"`
		RenewUntil int64 `json:"renew_until"`
	}
	if err := json.Unmarshal(payload, &c); err != nil || c.Exp == 0 {
		return time.Time{}, errors.New("no expiry")
	}
	return time.Unix(max(c.Exp, c.RenewUntil), 0), nil
}

func (s *Stack) composeArgs() []string {
	args := []string{"compose", "--project-name", s.Project, "--project-directory", s.Dir, "--file", filepath.Join(s.Dir, "compose.yaml")}
	if s.ExtraFile != "" {
		args = append(args, "--file", s.ExtraFile)
	}
	return args
}

func (s *Stack) compose(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	if err := s.writeRecipe(ctx); err != nil {
		return nil, err
	}
	return s.Docker.Output(ctx, stdin, append(s.composeArgs(), args...)...)
}

func (s *Stack) containerID(ctx context.Context) string {
	out, err := s.compose(ctx, nil, "ps", "--quiet", service)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (s *Stack) running(ctx context.Context) bool {
	id := s.containerID(ctx)
	if id == "" {
		return false
	}
	out, err := s.Docker.Output(ctx, nil, "inspect", "--format", "{{.State.Running}}", id)
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// inGateway runs a keylatch command in the gateway's image, with its state and
// its login, in the running container or else in a one-off one.
func (s *Stack) inGateway(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	if s.running(ctx) {
		return s.compose(ctx, stdin, append([]string{"exec", "-T", service, "/keylatch"}, args...)...)
	}
	return s.compose(ctx, stdin, append([]string{"run", "--rm", "--no-deps", "-T", service}, args...)...)
}

// ensureVolumes creates the volumes that hold the login and the pass. The pass
// volume starts with a folder the container user owns.
func (s *Stack) ensureVolumes(ctx context.Context) error {
	for _, v := range []string{"secrets", "tokens"} {
		if _, err := s.Docker.Output(ctx, nil, "volume", "create", s.volume(v)); err != nil {
			return onboarding.ErrDockerStart.With(err)
		}
	}
	err := s.copyIn(ctx, s.volume("tokens"), tokensDir, []entry{{name: "t", dir: true, mode: 0o700}})
	if err != nil {
		return onboarding.ErrDockerStart.With(err)
	}
	return nil
}

type entry struct {
	name string
	data []byte
	mode int64
	dir  bool
}

// copyIn writes files into a volume as the container user. Docker keeps the
// owner and mode of the archive, so no sudo and no file on the host is needed.
func (s *Stack) copyIn(ctx context.Context, volume, mount string, files []entry) error {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		h := &tar.Header{Name: f.name, Mode: f.mode, Uid: containerUID, Gid: containerUID, Size: int64(len(f.data)), Typeflag: tar.TypeReg}
		if f.dir {
			h.Name, h.Typeflag, h.Size = strings.TrimSuffix(f.name, "/")+"/", tar.TypeDir, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if _, err := tw.Write(f.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	defer clear(buf.Bytes())
	return s.withHolder(ctx, volume, mount, func(name string) error {
		_, err := s.Docker.Output(ctx, bytes.NewReader(buf.Bytes()), "cp", "-", name+":"+mount)
		return err
	})
}

// errNotThere says the volume was read and the file is not in it. Any other
// error means the volume could not be read.
var errNotThere = errors.New("not in the volume")

// copyOut reads one file from a volume, and only that file. When the copy
// fails it asks whether the holder container is still there: if it is, the file
// is absent; if not, Docker failed and nothing is known. That does not depend on
// Docker's wording.
func (s *Stack) copyOut(ctx context.Context, volume, mount, file string) ([]byte, error) {
	var data []byte
	err := s.withHolder(ctx, volume, mount, func(name string) error {
		out, err := s.Docker.Output(ctx, nil, "cp", name+":"+mount+"/"+file, "-")
		if err != nil {
			if _, ierr := s.Docker.Output(ctx, nil, "inspect", "--format", "{{.Id}}", name); ierr == nil {
				return errNotThere
			}
			return err
		}
		tr := tar.NewReader(bytes.NewReader(out))
		h, err := tr.Next()
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || path.Clean(h.Name) != path.Base(file) {
			return errors.New("the copy is not the file asked for")
		}
		data, err = io.ReadAll(io.LimitReader(tr, 1<<16))
		return err
	})
	return data, err
}

// holderLabel marks the containers Keylatch makes only to reach a volume.
const holderLabel = "dev.keylatch.holder"

// withHolder runs f with a container that is created, never started, only to
// reach a volume with docker cp. Its name is its own, and it is removed
// afterwards.
func (s *Stack) withHolder(ctx context.Context, volume, mount string, f func(name string) error) error {
	var id [6]byte
	if _, err := randRead(id[:]); err != nil {
		return err
	}
	name := fmt.Sprintf("%s-holder-%x", s.Project, id)
	if _, err := s.Docker.Output(ctx, nil, "create", "--name", name, "--label", holderLabel+"="+s.Project,
		"--pids-limit", "16", "--volume", volume+":"+mount, s.Image); err != nil {
		return err
	}
	defer func() { _, _ = s.Docker.Output(context.WithoutCancel(ctx), nil, "rm", "--force", name) }()
	return f(name)
}

// Begin takes the lock that keeps two setups from running at once and removes
// holder containers a stopped run left behind, found by their label. Call the
// returned function when done.
func (s *Stack) Begin(ctx context.Context) (func(), error) {
	if err := s.CheckFolder(); err != nil {
		return nil, err
	}
	release, err := lockFile(filepath.Join(s.Dir, "setup.lock"))
	if err != nil {
		return nil, onboarding.ErrDockerBusy.With(err)
	}
	out, err := s.Docker.Output(ctx, nil, "ps", "--all", "--quiet", "--filter", "label="+holderLabel+"="+s.Project)
	if err == nil {
		if ids := strings.Fields(string(out)); len(ids) > 0 {
			_, _ = s.Docker.Output(ctx, nil, append([]string{"rm", "--force"}, ids...)...)
		}
	}
	return release, nil
}

// Target says which Docker the commands go to. It refuses one on another
// computer, since the vault login would travel there, and it fails closed when
// it cannot tell. A unix socket outside the standard places must belong to root
// or to this user, and the person must confirm it (ConfirmedHost). The host is
// empty for the default local one.
func (s *Stack) Target(ctx context.Context) (string, error) {
	host := strings.TrimSpace(s.DockerHost)
	if host == "" {
		out, err := s.Docker.Output(ctx, nil, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
		if err != nil {
			return "", onboarding.ErrDockerStopped.With(err)
		}
		host = strings.TrimSpace(string(out))
	}
	switch {
	case host == "":
		return "", onboarding.ErrDockerStopped
	case host == "unix:///var/run/docker.sock" || host == "npipe:////./pipe/docker_engine":
		return "", nil
	case strings.HasPrefix(host, "unix://"):
		path := strings.TrimPrefix(host, "unix://")
		if !filepath.IsAbs(path) {
			return host, onboarding.ErrDockerRemote
		}
		owner, err := s.socketOwner(path)
		standard := s.standardSocket(path)
		if err == nil && owner != 0 && owner != s.uid() {
			return host, onboarding.ErrDockerSocketOwner
		}
		if standard {
			return host, nil
		}
		if err != nil {
			return host, onboarding.ErrDockerSocketOwner.With(err)
		}
		if !s.confirmed(host) {
			return host, onboarding.ErrDockerSocket
		}
		return host, nil
	case strings.HasPrefix(host, "npipe://"):
		if !standardPipes[host] && !s.confirmed(host) {
			return host, onboarding.ErrDockerSocket
		}
		return host, nil
	}
	return host, onboarding.ErrDockerRemote
}

// standardSocket reports whether path is where Docker or Podman put their
// socket: the system ones and the person's own runtime directory.
func (s *Stack) standardSocket(path string) bool {
	known := []string{"/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock", "/var/run/podman/podman.sock"}
	if d := s.RuntimeDir; d != "" && filepath.IsAbs(d) {
		known = append(known, filepath.Join(d, "docker.sock"), filepath.Join(d, "podman", "podman.sock"))
	}
	// The sockets of Docker Desktop, Colima, OrbStack and Rancher Desktop sit in
	// the person's own home.
	if h := s.HomeDir; h != "" && filepath.IsAbs(h) {
		known = append(known, filepath.Join(h, ".docker", "run", "docker.sock"), filepath.Join(h, ".orbstack", "run", "docker.sock"),
			filepath.Join(h, ".rd", "docker.sock"), filepath.Join(h, "Library", "Containers", "com.docker.docker", "Data", "docker.raw.sock"))
		if m, _ := filepath.Match(filepath.Join(h, ".colima", "*", "docker.sock"), path); m {
			return true
		}
	}
	for _, k := range known {
		if path == k {
			return true
		}
	}
	return false
}

// standardPipes are the named pipes Docker Desktop on Windows listens on.
var standardPipes = map[string]bool{
	"npipe:////./pipe/docker_engine":            true,
	"npipe:////./pipe/dockerDesktopLinuxEngine": true,
}

// confirmedFile remembers a socket the person said to use. It sits in the
// recipe folder, which only this user may write.
const confirmedFile = "confirmed-host"

func (s *Stack) confirmed(host string) bool {
	if host != "" && host == s.ConfirmedHost {
		return true
	}
	return s.remembered(confirmedFile, host)
}

// remembered reports that the person confirmed exactly this value before.
func (s *Stack) remembered(file, value string) bool {
	b, err := os.ReadFile(filepath.Join(s.Dir, file))
	return err == nil && value != "" && strings.TrimSpace(string(b)) == value
}

// confirmedProgramFile remembers the docker program the person said to use.
const confirmedProgramFile = "confirmed-program"

// programFolders are where Windows puts programs that an administrator
// installed, so a docker.exe there needs no question.
func (s *Stack) programFolders() []string {
	if len(s.ProgramFiles) > 0 {
		return s.ProgramFiles
	}
	return []string{`C:\Program Files`, `C:\Program Files (x86)`}
}

// Program checks the docker program. On Windows one outside Program Files is
// used only once the person has said it is theirs; a different path asks
// again. Elsewhere it needs no question. Nothing is run to find out.
func (s *Stack) Program() error {
	p, ok := s.Docker.(interface{ Path() string })
	if !ok || (s.OS != "" && s.OS != "windows") || (s.OS == "" && goos != "windows") {
		return nil
	}
	prog := p.Path()
	key := func(v string) string { return strings.ToLower(strings.TrimRight(strings.ReplaceAll(v, `\`, "/"), "/")) }
	for _, d := range s.programFolders() {
		if k := key(d); strings.HasPrefix(key(prog), k+"/") {
			return nil
		}
	}
	if s.remembered(confirmedProgramFile, key(prog)) || (s.ConfirmedProgram != "" && key(s.ConfirmedProgram) == key(prog)) {
		return nil
	}
	e := *onboarding.ErrDockerProgram
	e.Message = "Keylatch found docker.exe at " + prog + ", which is not in Program Files. Confirm that it is yours, then run this again."
	return &e
}

// ProgramPath is the docker program that will run, for the question.
func (s *Stack) ProgramPath() string {
	if p, ok := s.Docker.(interface{ Path() string }); ok {
		return p.Path()
	}
	return ""
}

// ConfirmProgram records that the person said to use the docker program.
func (s *Stack) ConfirmProgram() error {
	prog := s.ProgramPath()
	s.ConfirmedProgram = prog
	if err := s.CheckFolder(); err != nil {
		return err
	}
	return writeAtomic(s.Dir, confirmedProgramFile, []byte(strings.ToLower(strings.TrimRight(strings.ReplaceAll(prog, `\`, "/"), "/"))+"\n"))
}

// Confirm records that the person said to use this Docker host. A different
// host asks again.
func (s *Stack) Confirm(host string) error {
	s.ConfirmedHost = host
	if err := s.CheckFolder(); err != nil {
		return err
	}
	return writeAtomic(s.Dir, confirmedFile, []byte(host+"\n"))
}

func (s *Stack) uid() int {
	if s.UID != nil {
		return s.UID()
	}
	return os.Getuid()
}

func (s *Stack) socketOwner(path string) (int, error) {
	if s.Owner != nil {
		return s.Owner(path)
	}
	return fileOwner(path)
}

// Pinned reports whether the image is named by its digest, not only by a tag.
func (s *Stack) Pinned() bool { return strings.Contains(s.Image, "@sha256:") }

// ImageRef names the release image for a version, by digest when the build
// knows it.
func ImageRef(version, digest string) string {
	ref := "ghcr.io/keylatch/keylatch:" + strings.TrimPrefix(version, "v")
	if digest != "" {
		ref += "@" + digest
	}
	return ref
}

// RemoveCommands are what take Keylatch out of Docker again, one command per
// line, so none needs a shell operator.
func (s *Stack) RemoveCommands() []string {
	return []string{s.composeCommand("down --volumes"), "docker volume rm " + quoteArg(s.volume("secrets")) + " " + quoteArg(s.volume("tokens"))}
}
