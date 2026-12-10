package vmtunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	gossh "golang.org/x/crypto/ssh"
)

// Errors that name why a destination cannot be used. None carries ssh's text.
var (
	ErrJumpHost     = errors.New("the destination is reached through a jump host or a proxy command")
	ErrNoHostChecks = errors.New("the ssh configuration for the destination turns host key checking off")
	ErrResolve      = errors.New("ssh could not resolve the destination")
)

// Target is where ssh connects, as ssh itself resolved it.
type Target struct {
	User, Host string
	Port       int
}

// Resolve asks ssh how it would connect to d, using the person's ssh
// configuration, so an alias keeps working. The background connection uses
// the result alone, with no configuration file. Destinations that need a jump
// host or whose configuration disables host key checking are refused.
func Resolve(ctx context.Context, r Runner, ssh string, d Dest) (Target, error) {
	if !validDest(d) {
		return Target{}, ErrDestination
	}
	res, err := r.Run(ctx, []string{ssh, "-G", "--", d.String()}, nil)
	if err != nil || res.Exit != 0 {
		return Target{}, ErrResolve
	}
	t := Target{Port: 22}
	sc := bufio.NewScanner(bytes.NewReader(res.Stdout))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), " ")
		switch strings.ToLower(k) {
		case "user":
			t.User = v
		case "hostname":
			t.Host = v
		case "port":
			p, err := strconv.Atoi(v)
			if err != nil || p < 1 || p > 65535 {
				return Target{}, ErrResolve
			}
			t.Port = p
		case "proxyjump", "proxycommand":
			if v != "" && v != "none" {
				return Target{}, ErrJumpHost
			}
		case "stricthostkeychecking":
			if v == "false" || v == "no" || v == "off" {
				return Target{}, ErrNoHostChecks
			}
		}
	}
	if !userRE.MatchString(t.User) || !hostRE.MatchString(t.Host) {
		return Target{}, ErrResolve
	}
	return t, nil
}

func validDest(d Dest) bool {
	return hostRE.MatchString(d.Host) && (d.User == "" || userRE.MatchString(d.User))
}

// InteractiveArgs is the ssh command that runs sh on the VM with the person's
// own configuration and agent: for the one-time install only. It never
// forwards the agent, X11 or ports, and asks ssh for no terminal.
func InteractiveArgs(ssh string, d Dest) ([]string, error) {
	if !validDest(d) {
		return nil, ErrDestination
	}
	return []string{ssh, "-a", "-x", "-T",
		"-oForwardAgent=no", "-oClearAllForwardings=yes", "-oConnectTimeout=20", "-oLogLevel=DEBUG1",
		"--", d.String(), "sh -s"}, nil
}

// Link is the background connection to one VM.
type Link struct {
	// SSH is the absolute path of the ssh program.
	SSH string
	// Key is the dedicated private key; KnownHosts the file of host keys that
	// belong to this VM only.
	Key, KnownHosts string
	Target
}

func (l Link) base() []string {
	return []string{l.SSH, "-T", "-a", "-x",
		"-F", "/dev/null",
		"-i", l.Key,
		"-oIdentitiesOnly=yes", "-oIdentityAgent=none",
		"-oBatchMode=yes", "-oPreferredAuthentications=publickey",
		"-oPasswordAuthentication=no", "-oKbdInteractiveAuthentication=no",
		"-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + l.KnownHosts, "-oGlobalKnownHostsFile=/dev/null",
		"-oForwardAgent=no", "-oConnectTimeout=15",
		"-p", strconv.Itoa(l.Port), "-l", l.User}
}

// TunnelArgs is the command the background service runs: no command on the
// VM, one remote forward from the VM's loopback to the host's.
func (l Link) TunnelArgs(guestPort, hostPort int) []string {
	return append(l.base(), "-N",
		"-oExitOnForwardFailure=yes", "-oServerAliveInterval=15", "-oServerAliveCountMax=3",
		"-R", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", guestPort, hostPort),
		"--", l.Host)
}

// CheckArgs is the command that runs the VM's check script. The VM runs it
// whatever the client asks for, so it cannot run anything else.
func (l Link) CheckArgs() []string {
	return append(l.base(), "-oClearAllForwardings=yes", "--", l.Host)
}

// NewKey creates a key for one VM: the private key in OpenSSH format and the
// public key line. The key has no passphrase because only a background
// service uses it and it can do nothing but the restricted forward.
func NewKey(comment string) (private []byte, public string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	blk, err := gossh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, "", err
	}
	sp, err := gossh.NewPublicKey(pub)
	if err != nil {
		return nil, "", err
	}
	return pem.EncodeToMemory(blk), strings.TrimSpace(string(gossh.MarshalAuthorizedKey(sp))), nil
}

// KeyTag is the comment that marks the key of one VM in authorized_keys, so
// the line can be found and replaced.
func KeyTag(name string) string { return "keylatch-vm-" + name }

var pubKeyRE = regexp.MustCompile(`^(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa) [A-Za-z0-9+/]+={0,2}$`)

// AuthorizedLine is the authorized_keys entry for the dedicated key. The key
// may forward one port on the VM's loopback and run one script that only
// reports; "restrict" turns off everything else, permitopen="keylatch.invalid:1" refuses
// forwards from the VM's side into this computer's network, the forced command
// is why a shell is not available, and no client option can change any of it.
func AuthorizedLine(pub, name string, guestPort int, checkScript string) (string, error) {
	fields := strings.Fields(pub)
	if len(fields) < 2 || !pubKeyRE.MatchString(fields[0]+" "+fields[1]) {
		return "", errors.New("the public key is not usable")
	}
	if !ValidName(name) || guestPort < 1 || guestPort > 65535 || !safePath(checkScript) {
		return "", errors.New("the key restrictions are not valid")
	}
	return fmt.Sprintf(`restrict,port-forwarding,permitlisten="127.0.0.1:%d",permitopen="keylatch.invalid:1",command="%s" %s %s %s`,
		guestPort, checkScript, fields[0], fields[1], KeyTag(name)), nil
}

// KnownHosts renders the host keys the VM reported over the connection the
// person verified, for the background connection to trust and nothing else.
func KnownHosts(t Target, keys []string) (string, error) {
	host := t.Host
	if t.Port != 22 {
		host = fmt.Sprintf("[%s]:%d", t.Host, t.Port)
	}
	var b strings.Builder
	for _, k := range keys {
		if !pubKeyRE.MatchString(k) {
			return "", errors.New("the VM reported a host key that cannot be used")
		}
		b.WriteString(host + " " + k + "\n")
	}
	if b.Len() == 0 {
		return "", errors.New("the VM reported no host key")
	}
	return b.String(), nil
}

// WritePrivate writes secret data to path, atomically, mode 0600, in a 0700
// directory. A symbolic link at path is replaced, not followed.
func WritePrivate(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".keylatch-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadOrCreateKey returns the public key line of the dedicated key at path,
// creating the key first when there is none.
func LoadOrCreateKey(path, comment string) (string, error) {
	if b, err := os.ReadFile(path); err == nil {
		s, err := gossh.ParsePrivateKey(b)
		if err != nil {
			return "", errors.New("the key of this VM cannot be read")
		}
		return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(s.PublicKey()))), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	priv, pub, err := NewKey(comment)
	if err != nil {
		return "", err
	}
	return pub, WritePrivate(path, priv)
}
