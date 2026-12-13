package vmtunnel

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Guest is what is kept about one VM. It holds no secret.
type Guest struct {
	Name string `json:"name"`
	// Destination is what the person typed.
	Destination string `json:"destination"`
	User        string `json:"user"`
	Host        string `json:"host"`
	SSHPort     int    `json:"ssh_port"`
	Home        string `json:"home"`
	// GHPath is the real gh on the VM, empty when there is none.
	GHPath string `json:"gh_path,omitempty"`
	// HostPort is the gateway listener this VM alone uses; GuestPort is the
	// port the VM sees it on.
	HostPort     int      `json:"host_port"`
	GuestPort    int      `json:"guest_port"`
	Repositories []string `json:"repositories"`
}

// Target is where ssh connects.
func (g Guest) Target() Target { return Target{User: g.User, Host: g.Host, Port: g.SSHPort} }

// Owners lists the accounts of the repositories, in order of first use.
func (g Guest) Owners() []string {
	var out []string
	for _, r := range g.Repositories {
		o, _, _ := strings.Cut(r, "/")
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out
}

// Store keeps the guests of this computer in Dir.
type Store struct{ Dir string }

// Path is the host list file.
func (s Store) Path() string { return filepath.Join(s.Dir, "guests.json") }

// KeyPath is the dedicated private key of a VM.
func (s Store) KeyPath(name string) string { return filepath.Join(s.Dir, "vm", name, "id_ed25519") }

// KnownHostsPath is the file of host keys that belong to a VM only.
func (s Store) KnownHostsPath(name string) string {
	return filepath.Join(s.Dir, "vm", name, "known_hosts")
}

type guestsFile struct {
	Version int     `json:"version"`
	Guests  []Guest `json:"guests"`
}

func (s Store) load() (guestsFile, error) {
	b, err := os.ReadFile(s.Path())
	if errors.Is(err, fs.ErrNotExist) {
		return guestsFile{Version: 1}, nil
	}
	if err != nil {
		return guestsFile{}, err
	}
	var f guestsFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Version != 1 {
		return guestsFile{}, errors.New("the host list is not readable")
	}
	for _, g := range f.Guests {
		if !ValidName(g.Name) || g.SSHPort < 1 || g.HostPort < 1 || g.GuestPort < 1 {
			return guestsFile{}, errors.New("the host list has an entry that is not valid")
		}
	}
	return f, nil
}

// Get returns the guest called name.
func (s Store) Get(name string) (Guest, bool, error) {
	f, err := s.load()
	if err != nil {
		return Guest{}, false, err
	}
	for _, g := range f.Guests {
		if g.Name == name {
			return g, true, nil
		}
	}
	return Guest{}, false, nil
}

// All returns every guest, ordered by name.
func (s Store) All() ([]Guest, error) {
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	slices.SortFunc(f.Guests, func(a, b Guest) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	return f.Guests, nil
}

// Remove forgets the guest called name.
func (s Store) Remove(name string) error {
	f, err := s.load()
	if err != nil {
		return err
	}
	f.Guests = slices.DeleteFunc(f.Guests, func(x Guest) bool { return x.Name == name })
	if len(f.Guests) == 0 {
		if err := os.Remove(s.Path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return WritePrivate(s.Path(), append(b, '\n'))
}

// RemoveFiles deletes the key and the host keys of a VM.
func (s Store) RemoveFiles(name string) error {
	dir := filepath.Dir(s.KeyPath(name))
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	_ = os.Remove(filepath.Dir(dir)) // only when empty
	return nil
}

// Put adds the guest or replaces the one of the same name. The file is mode
// 0600 in a 0700 directory.
func (s Store) Put(g Guest) error {
	f, err := s.load()
	if err != nil {
		return err
	}
	f.Guests = slices.DeleteFunc(f.Guests, func(x Guest) bool { return x.Name == g.Name })
	f.Guests = append(f.Guests, g)
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return WritePrivate(s.Path(), append(b, '\n'))
}
