package brokerd

import (
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

// accountDefaults has nothing to fill in on Windows: the account map supplies
// the home lookup (applyWindows).
func (*Options) accountDefaults() {}

// homeOf is the profile directory of the account partition id belongs to.
func (m *AccountMap) homeOf(id uint32) (string, error) {
	sid, ok := m.SID(id)
	if !ok {
		return "", fmt.Errorf("partition %d has no account", id)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer func() { _ = k.Close() }()
	v, _, err := k.GetStringValue("ProfileImagePath")
	if err != nil {
		return "", err
	}
	if v == "" {
		return "", errors.New("the account's profile has no path")
	}
	home, err := registry.ExpandString(v)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(home) {
		return "", fmt.Errorf("the account's profile path %q is not absolute", home)
	}
	return home, nil
}
