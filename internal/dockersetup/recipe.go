package dockersetup

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/keylatch/keylatch/examples"
	"github.com/keylatch/keylatch/internal/onboarding"
)

func randRead(b []byte) (int, error) { return rand.Read(b) }

// overrideNames are the files Compose would merge into the recipe by itself.
var overrideNames = []string{"compose.override.yaml", "compose.override.yml", "docker-compose.override.yaml", "docker-compose.override.yml"}

// CheckFolder makes the recipe folder if needed and refuses one that is not a
// plain folder, or that holds a compose override: such a file could change
// where the vault login goes.
func (s *Stack) CheckFolder() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(s.Dir); err != nil || !fi.IsDir() {
		return onboarding.ErrDockerFolder
	}
	for _, n := range overrideNames {
		p := filepath.Join(s.Dir, n)
		if _, err := os.Lstat(p); err == nil {
			e := *onboarding.ErrDockerOverride
			e.Message += " The file is " + p + "."
			return &e
		}
	}
	return nil
}

// writeAtomic writes a file next to its final name and renames it into place,
// so a symlink at the final name is replaced, never followed.
func writeAtomic(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, ".tmp-"+name+"-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

// writeRecipe writes the compose file and its values to Dir. It holds nothing
// secret, so the person never edits it and a new release can replace it.
func (s *Stack) writeRecipe(ctx context.Context) error {
	if s.written {
		return nil
	}
	if s.vault == "" {
		return onboarding.ErrDockerVaultLogin
	}
	if !s.subnet.IsValid() {
		sub, err := s.chooseSubnet(ctx)
		if err != nil {
			return err
		}
		s.subnet = sub
	}
	if err := s.CheckFolder(); err != nil {
		return err
	}
	compose, err := examples.Docker.ReadFile("docker/setup/compose." + s.vault + ".yaml")
	if err != nil {
		return err
	}
	files := map[string][]byte{"compose.yaml": compose}
	if s.vault == OnePass {
		if files["Dockerfile.op"], err = examples.Docker.ReadFile("docker/Dockerfile.op"); err != nil {
			return err
		}
	}
	files[".env"] = []byte(fmt.Sprintf("KEYLATCH_PROJECT=%s\nKEYLATCH_IMAGE=%s\nKEYLATCH_SUBNET=%s\nKEYLATCH_GATEWAY_IP=%s\n",
		s.Project, s.Image, s.subnet, s.gatewayIP()))
	for name, data := range files {
		if err := writeAtomic(s.Dir, name, data); err != nil {
			return err
		}
	}
	s.written = true
	return nil
}

// chooseSubnet keeps the range an earlier run chose while it is still free or
// already ours, and otherwise takes the first /24 in 172.30.0.0/16 and
// 172.31.0.0/16 that no Docker network and no network interface of this
// computer uses.
func (s *Stack) chooseSubnet(ctx context.Context) (netip.Prefix, error) {
	if prev, ok := s.previousSubnet(); ok {
		if _, err := s.Docker.Output(ctx, nil, "network", "inspect", s.Network()); err == nil {
			return prev, nil
		}
	}
	taken, err := s.takenRanges(ctx)
	if err != nil {
		return netip.Prefix{}, onboarding.ErrDockerNetwork.With(err)
	}
	free := func(p netip.Prefix) bool {
		for _, t := range taken {
			if t.Overlaps(p) {
				return false
			}
		}
		return true
	}
	if prev, ok := s.previousSubnet(); ok && free(prev) {
		return prev, nil
	}
	for _, second := range []byte{30, 31} {
		for third := 0; third < 256; third++ {
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{172, second, byte(third), 0}), 24)
			if free(p) {
				return p, nil
			}
		}
	}
	return netip.Prefix{}, onboarding.ErrDockerNetwork
}

func (s *Stack) previousSubnet() (netip.Prefix, bool) {
	data, err := os.ReadFile(filepath.Join(s.Dir, ".env"))
	if err != nil {
		return netip.Prefix{}, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "KEYLATCH_SUBNET="); ok {
			p, err := netip.ParsePrefix(strings.TrimSpace(v))
			if err != nil || !p.Addr().Is4() || p.Bits() != 24 || !p.Addr().IsPrivate() {
				return netip.Prefix{}, false
			}
			return p.Masked(), true
		}
	}
	return netip.Prefix{}, false
}

func (s *Stack) takenRanges(ctx context.Context) ([]netip.Prefix, error) {
	var taken []netip.Prefix
	ids, err := s.Docker.Output(ctx, nil, "network", "ls", "--quiet")
	if err != nil {
		return nil, err
	}
	if f := strings.Fields(string(ids)); len(f) > 0 {
		out, err := s.Docker.Output(ctx, nil, append([]string{"network", "inspect", "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}"}, f...)...)
		if err != nil {
			return nil, err
		}
		for _, f := range strings.Fields(string(out)) {
			if p, err := netip.ParsePrefix(f); err == nil {
				taken = append(taken, p)
			}
		}
	}
	addrs := s.Addrs
	if addrs == nil {
		addrs = interfacePrefixes
	}
	host, err := addrs()
	if err != nil {
		return nil, err
	}
	return append(taken, host...), nil
}

func interfacePrefixes() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out, nil
}
