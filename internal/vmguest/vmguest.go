// Package vmguest renders the per-user files a VM needs so that
// git and gh reach GitHub through a loopback listener on the same machine.
//
// Everything is derived from plain data (Config). Nothing here uses the
// network, SSH or root, and no real token is ever part of the rendered files:
// the token lives alone in a 0600 file that the git credential
// helper and the gh wrapper read each time they run.
//
// Git cannot read a proxy password from a file, and a proxy URL that carries
// the password would put the token into a config file that git reads on every
// invocation. The rendered git settings therefore name the proxy by user only;
// git then asks its credential helper for the proxy password, and the helper
// reads the token file at call time. The token reaches no argument, no git
// setting and no log. The gh wrapper must put the token into HTTPS_PROXY,
// because gh has no other hook; that value lives only in the environment of the
// gh process, which other users cannot read.
//
// Owners, repositories, the listener, the CA and every path are validated
// strictly before anything is rendered, so no value can add a line to a git
// configuration or a command to a shell script.
package vmguest

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"strings"
)

// Marker is the line every file written here carries, so a file that does not
// have it is never replaced or removed.
const Marker = "Managed by keylatch. Do not edit."

// Config is the plain data the guest files are rendered from.
type Config struct {
	// Home is the absolute home directory of the guest user.
	Home string
	// Owners are the GitHub accounts whose repositories the guest may use.
	Owners []string
	// Repositories are "owner/name" entries; each owner must be in Owners.
	// No rendered file limits repositories: git and gh send any repository of
	// an owner to the listener, and only the listener refuses the others. The
	// list is validated here for the callers that check each repository.
	Repositories []string
	// Listener is the loopback address of the proxy, as "127.0.0.1:port" or
	// "[::1]:port".
	Listener string
	// CAPEM is the public certificate that signs the proxy's certificates.
	CAPEM []byte
	// GHPath is the absolute path of the real gh. Empty means gh is not
	// installed and no wrapper is rendered.
	GHPath string
}

// File is one rendered file. Path is absolute.
type File struct {
	Path    string
	Mode    fs.FileMode
	Content []byte
}

const (
	configDirName = ".config/keylatch"
	marker        = Marker
	maxCABytes    = 64 << 10
	maxOwners     = 64
	maxRepos      = 1024
)

var (
	ownerRe = regexp.MustCompile(`^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$`)
	repoRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	// Paths end up inside git settings and single-quoted shell words, so the
	// alphabet has no quote, backslash, space, control character, "#", ";",
	// "$" or backtick.
	pathRe  = regexp.MustCompile(`^/[A-Za-z0-9._/+@=,:-]*$`)
	tokenRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,512}$`)
)

// Paths are the locations of the guest files below one home directory.
type Paths struct {
	Home, ConfigDir, CA, GitConf, GitCredential, Token, GitConfig, GHWrapper string
}

// PathsFor returns the file locations for a home directory.
func PathsFor(home string) (Paths, error) {
	if err := validatePath("home", home); err != nil {
		return Paths{}, err
	}
	dir := path.Join(home, configDirName)
	return Paths{
		Home: home, ConfigDir: dir,
		CA:            path.Join(dir, "proxy-ca.pem"),
		GitConf:       path.Join(dir, "git.conf"),
		GitCredential: path.Join(dir, "git-credential"),
		Token:         path.Join(dir, "token"),
		GitConfig:     path.Join(home, ".gitconfig"),
		GHWrapper:     path.Join(home, ".local/bin/gh"),
	}, nil
}

func validatePath(what, p string) error {
	switch {
	case p == "" || !path.IsAbs(p):
		return fmt.Errorf("%s must be an absolute path", what)
	case len(p) > 4096:
		return fmt.Errorf("%s is too long", what)
	case p == "/":
		return fmt.Errorf("%s must not be the root directory", what)
	case path.Clean(p) != p:
		return fmt.Errorf("%s must be a clean path", what)
	case !pathRe.MatchString(p):
		return fmt.Errorf("%s contains a character that is not allowed", what)
	}
	return nil
}

type validated struct {
	Paths
	owners   []string
	hostPort string
	ca       []byte
	ghPath   string
}

func (c Config) validate() (validated, error) {
	p, err := PathsFor(c.Home)
	if err != nil {
		return validated{}, err
	}
	v := validated{Paths: p}

	if n := len(c.Owners); n == 0 || n > maxOwners {
		return v, fmt.Errorf("owners: need between 1 and %d", maxOwners)
	}
	seen := map[string]bool{}
	for _, o := range c.Owners {
		if len(o) > 39 || !ownerRe.MatchString(o) {
			return v, fmt.Errorf("owner %q is not a valid GitHub account name", o)
		}
		k := strings.ToLower(o)
		if seen[k] {
			return v, fmt.Errorf("owner %q is listed twice", o)
		}
		seen[k] = true
		v.owners = append(v.owners, o)
	}

	if len(c.Repositories) > maxRepos {
		return v, errors.New("too many repositories")
	}
	for _, r := range c.Repositories {
		owner, name, ok := strings.Cut(r, "/")
		if !ok || !ownerRe.MatchString(owner) || len(owner) > 39 || !repoRe.MatchString(name) || name == "." || name == ".." {
			return v, fmt.Errorf("repository %q is not a valid owner/name", r)
		}
		if !seen[strings.ToLower(owner)] {
			return v, fmt.Errorf("repository %q belongs to an owner that is not listed", r)
		}
	}

	ap, err := netip.ParseAddrPort(c.Listener)
	if err != nil || ap.Port() == 0 || !ap.Addr().IsLoopback() || ap.Addr().Zone() != "" {
		return v, fmt.Errorf("listener %q must be a loopback IP address and port", c.Listener)
	}
	v.hostPort = ap.String()

	if v.ca, err = canonicalCA(c.CAPEM); err != nil {
		return v, err
	}

	if c.GHPath != "" {
		if err := validatePath("gh path", c.GHPath); err != nil {
			return v, err
		}
		if c.GHPath == p.GHWrapper {
			return v, errors.New("gh path must not be the wrapper itself")
		}
		v.ghPath = c.GHPath
	}
	return v, nil
}

// canonicalCA accepts only certificate blocks, re-encodes them and drops
// anything else, so the written file is exactly what was parsed.
func canonicalCA(in []byte) ([]byte, error) {
	if len(in) == 0 || len(in) > maxCABytes {
		return nil, errors.New("the CA certificate is missing or too large")
	}
	var out []byte
	rest := in
	for n := 0; ; n++ {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			if n == 0 || len(strings.TrimSpace(string(rest))) != 0 {
				return nil, errors.New("the CA certificate is not valid PEM")
			}
			return out, nil
		}
		if b.Type != "CERTIFICATE" || len(b.Headers) != 0 {
			return nil, errors.New("the CA file may hold certificates only")
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errors.New("the CA certificate cannot be parsed")
		}
		if n == 0 && !cert.IsCA {
			return nil, errors.New("the certificate is not a certificate authority")
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes})...)
	}
}

// Render returns the files to put on the guest, without touching the disk.
// The guest also needs an include.path entry for GitConf in its global git
// configuration, which is a setting and not a file.
func (c Config) Render() ([]File, error) {
	v, err := c.validate()
	if err != nil {
		return nil, err
	}
	files := []File{
		{v.CA, 0o644, v.ca},
		{v.GitConf, 0o600, []byte(renderGitConf(v))},
		{v.GitCredential, 0o700, []byte(renderCredentialHelper(v))},
	}
	if v.ghPath != "" {
		files = append(files, File{v.GHWrapper, 0o755, []byte(renderGHWrapper(v))})
	}
	return files, nil
}

// Validate reports whether the configuration can be rendered, without
// rendering it.
func (c Config) Validate() error {
	_, err := c.validate()
	return err
}

// ValidToken reports whether s has the shape of a guest token, which is the
// only shape the token file and the generated scripts accept.
func ValidToken(s string) bool { return tokenRe.MatchString(s) }
