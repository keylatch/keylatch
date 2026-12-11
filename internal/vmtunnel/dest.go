package vmtunnel

import (
	"errors"
	"regexp"
	"strings"
)

// ErrDestination means the destination is not a plain [user@]host.
var ErrDestination = errors.New("the destination must look like user@host")

var (
	userRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,31}$`)
	hostRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// Dest is a destination as the person typed it.
type Dest struct {
	// User is empty when the person gave none: ssh then decides.
	User string
	// Host is a host name, an address or an alias from the ssh configuration.
	Host string
}

// ParseDest accepts [user@]host with names made of letters, digits, dots and
// hyphens only. A value that starts with a hyphen could be read by ssh as an
// option, so it is refused here and again before ssh runs.
func ParseDest(s string) (Dest, error) {
	user, host, ok := strings.Cut(s, "@")
	if !ok {
		user, host = "", s
	}
	if (user != "" && !userRE.MatchString(user)) || (ok && user == "") || !hostRE.MatchString(host) {
		return Dest{}, ErrDestination
	}
	return Dest{User: user, Host: host}, nil
}

// String is the destination in the form ssh takes.
func (d Dest) String() string {
	if d.User == "" {
		return d.Host
	}
	return d.User + "@" + d.Host
}

// Name is how the VM is called on screen and in file and service names.
func (d Dest) Name() string { return strings.ToLower(d.Host) }

// ValidName reports whether s can be a VM name.
func ValidName(s string) bool { return hostRE.MatchString(s) && s == strings.ToLower(s) }
