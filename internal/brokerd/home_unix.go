//go:build !windows

package brokerd

import (
	"fmt"
	"os/user"
	"strconv"
)

// accountDefaults fills in what a Unix broker reads from the system: the home
// directory of an account from the account database.
func (o *Options) accountDefaults() {
	if o.Home == nil {
		o.Home = accountHome
	}
}

// accountHome is the home directory the system's account database gives uid.
func accountHome(uid uint32) (string, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", err
	}
	if u.HomeDir == "" {
		return "", fmt.Errorf("account %d has no home directory", uid)
	}
	return u.HomeDir, nil
}
