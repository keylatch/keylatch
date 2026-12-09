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
	"path/filepath"
	"regexp"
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

var actorRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// containerUID owns the files the gateway container reads and writes.
const containerUID = 65532

const (
	service    = "keylatch"
	secretsDir = "/secrets"
	tokensDir  = "/tokens"
	readyFile  = "ready"
	passFile   = "t/agent"
	port       = "7878"
	tryPath    = "/sdk/openrouter/api/v1/models"
	passActor  = "docker-agents"
	passTTL    = "1h"
	// minLife is the least time a pass must have left to be reused.
	minLife = 10 * time.Minute
)

// PassLife is how long a pass lasts, as the screens say it.
const PassLife = "1 hour"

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
	// Protected lists folders of this computer that hold Keylatch's own state.
	// A container that mounts one, or a folder above or below one, is refused.
	Protected []string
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
		return "", onboarding.ErrDockerVaultLogin.With(err)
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
		return onboarding.ErrDockerKeyRejected.With(err)
	}
	if !bytes.Contains(out, []byte(`"openrouter"`)) {
		return onboarding.ErrDockerKeyRejected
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
			return onboarding.ErrDockerStart.With(err)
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
		return onboarding.ErrDockerStart.With(err)
	}
	return nil
}

// Start starts the gateway and waits until it is healthy.
func (s *Stack) Start(ctx context.Context) error {
	if err := s.ensureVolumes(ctx); err != nil {
		return err
	}
	if _, err := s.compose(ctx, nil, "up", "--detach", "--wait"); err != nil {
		return onboarding.ErrDockerStart.With(err)
	}
	return nil
}

// PassLive checks that the agents' pass exists and has time left.
func (s *Stack) PassLive(ctx context.Context) error { return s.passLive(ctx, passFile) }

// PassLiveFor checks the pass of one actor.
func (s *Stack) PassLiveFor(ctx context.Context, actor string) error {
	return s.passLive(ctx, "t/"+actor)
}

func (s *Stack) passLive(ctx context.Context, file string) error {
	tok, err := s.readPassFile(ctx, file)
	if err != nil {
		return onboarding.ErrDockerNoToken.With(err)
	}
	defer clear(tok)
	exp, err := expiry(tok)
	if err != nil || exp.Sub(s.now()) < minLife {
		return onboarding.ErrDockerNoToken.With(err)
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
		"--ttl", passTTL, "--quiet", "--out", tokensDir+"/"+file)
	if err := s.Docker.Terminal(ctx, args...); err != nil {
		return onboarding.ErrDockerNoToken.With(err)
	}
	return nil
}

// Try asks OpenRouter for its models through the gateway, from a container of
// its own on the agents' network, calling the gateway by its address. The pass
// goes in on standard input.
func (s *Stack) Try(ctx context.Context) error { return s.try(ctx, passFile) }

func (s *Stack) try(ctx context.Context, file string) error {
	tok, err := s.readPassFile(ctx, file)
	if err != nil {
		return onboarding.ErrDockerNoToken.With(err)
	}
	defer clear(tok)
	if err := s.writeRecipe(ctx); err != nil {
		return err
	}
	if bytes.ContainsAny(tok, "\"\\\r\n") {
		return onboarding.ErrDockerNoToken
	}
	cfg := append(append([]byte(`header = "Authorization: Bearer `), tok...), '"', '\n')
	defer clear(cfg)
	out, err := s.Docker.Output(ctx, bytes.NewReader(cfg), "run", "--rm", "-i", "--network", s.Network(),
		"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", s.probe(),
		"-sS", "--max-time", "30", "-o", "/dev/null", "-w", "%{http_code}", "--config", "-", s.Address()+tryPath)
	if err != nil {
		return onboarding.ErrDockerTryFailed.With(err)
	}
	if code := strings.TrimSpace(string(out)); code != "200" {
		return onboarding.ErrDockerTryFailed.With(fmt.Errorf("status %s", code))
	}
	return nil
}

func (s *Stack) readPassFile(ctx context.Context, file string) ([]byte, error) {
	tok, err := s.copyOut(ctx, s.volume("tokens"), tokensDir, file)
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(tok), nil
}

// expiry reads the expiry time of a token without checking its signature; the
// gateway checks that.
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
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &c); err != nil || c.Exp == 0 {
		return time.Time{}, errors.New("no expiry")
	}
	return time.Unix(c.Exp, 0), nil
}

func (s *Stack) composeArgs() []string {
	args := []string{"compose", "--project-name", s.Project, "--project-directory", s.Dir, "--file", filepath.Join(s.Dir, "compose.yaml")}
	if o := filepath.Join(s.Dir, "compose.override.yaml"); fileExists(o) {
		args = append(args, "--file", o)
	}
	return args
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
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

// copyOut reads one file from a volume.
func (s *Stack) copyOut(ctx context.Context, volume, mount, file string) ([]byte, error) {
	var data []byte
	err := s.withHolder(ctx, volume, mount, func(name string) error {
		out, err := s.Docker.Output(ctx, nil, "cp", name+":"+mount+"/"+file, "-")
		if err != nil {
			return err
		}
		tr := tar.NewReader(bytes.NewReader(out))
		if _, err := tr.Next(); err != nil {
			return err
		}
		data, err = io.ReadAll(io.LimitReader(tr, 1<<16))
		return err
	})
	return data, err
}

// withHolder runs f with a container that is created, never started, only to
// reach a volume with docker cp. It is removed afterwards.
func (s *Stack) withHolder(ctx context.Context, volume, mount string, f func(name string) error) error {
	name := s.Project + "-holder"
	_, _ = s.Docker.Output(ctx, nil, "rm", "--force", name)
	if _, err := s.Docker.Output(ctx, nil, "create", "--name", name, "--volume", volume+":"+mount, s.Image); err != nil {
		return err
	}
	defer func() { _, _ = s.Docker.Output(context.WithoutCancel(ctx), nil, "rm", "--force", name) }()
	return f(name)
}
