//go:build windows

package brokerd

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Errors of the password check.
var (
	// ErrPasswordRefused means Windows did not accept the password.
	ErrPasswordRefused = errors.New("brokerd: the password was not accepted")
	// ErrWrongAccount means the password belongs to an account other than the
	// one that asked.
	ErrWrongAccount = errors.New("brokerd: the password is for a different account than the requester's")
)

const logon32LogonNetwork = 3

var procLogonUser = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")

// PasswordCheck checks the password typed into the system's secure prompt. The
// service asks Windows whether the requester's own account and that password
// are valid, so one user's password cannot approve another user's request.
//
// The account that is checked is the one the daemon identified for the
// requester, resolved from its SID. An account with a blank password, or one
// barred from network sign-in, cannot be checked this way, and the answer is
// "presence unavailable" for it.
type PasswordCheck struct {
	Accounts *AccountMap
	// Resolve names the account of a SID as user and domain. Nil uses
	// LookupAccountSid.
	Resolve func(sid string) (user, domain string, err error)
	// Logon returns the SID of the account when the password is valid. Nil
	// calls LogonUserW.
	Logon func(user, domain string, password []byte) (sid string, err error)
}

// errLogonUnavailable marks an account LogonUserW cannot check: a blank
// password (ERROR_ACCOUNT_RESTRICTION) or no network sign-in right
// (ERROR_LOGON_TYPE_NOT_GRANTED).
var errLogonUnavailable = errors.New("the account cannot be checked with a password here")

func resolveSID(sid string) (user, domain string, err error) {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return "", "", err
	}
	user, domain, _, err = s.LookupAccount("")
	return user, domain, err
}

// Account returns the requester's account as DOMAIN\name, for the prompt to
// show.
func (p *PasswordCheck) Account(uid uint32) (string, error) {
	sid, ok := p.Accounts.SID(uid)
	if !ok {
		return "", fmt.Errorf("%w: the requester has no account on record", ErrPresenceUnavailable)
	}
	resolve := p.Resolve
	if resolve == nil {
		resolve = resolveSID
	}
	user, domain, err := resolve(sid)
	if err != nil {
		return "", fmt.Errorf("%w: the requester's account could not be named: %v", ErrPresenceUnavailable, err)
	}
	if domain == "" {
		return user, nil
	}
	return domain + `\` + user, nil
}

// Check verifies password for the user numbered uid and clears it.
func (p *PasswordCheck) Check(uid uint32, password []byte) error {
	defer clear(password)
	want, ok := p.Accounts.SID(uid)
	if !ok {
		return fmt.Errorf("%w: the requester has no account on record", ErrPresenceUnavailable)
	}
	resolve := p.Resolve
	if resolve == nil {
		resolve = resolveSID
	}
	user, domain, err := resolve(want)
	if err != nil {
		return fmt.Errorf("%w: the requester's account could not be named: %v", ErrPresenceUnavailable, err)
	}
	logon := p.Logon
	if logon == nil {
		logon = logonUser
	}
	got, err := logon(user, domain, password)
	if errors.Is(err, errLogonUnavailable) {
		return fmt.Errorf("%w: %v", ErrPresenceUnavailable, err)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPasswordRefused, err)
	}
	if !strings.EqualFold(got, want) {
		return ErrWrongAccount
	}
	return nil
}

// logonUser asks Windows to log the account on without creating an interactive
// session, which is the check a service makes, and returns the account's SID.
func logonUser(user, domain string, password []byte) (string, error) {
	if domain == "" && !strings.Contains(user, "@") {
		domain = "."
	}
	u, err := windows.UTF16PtrFromString(user)
	if err != nil {
		return "", err
	}
	var d *uint16
	if domain != "" {
		if d, err = windows.UTF16PtrFromString(domain); err != nil {
			return "", err
		}
	}
	var pw []uint16
	for rest := password; len(rest) > 0; {
		r, n := utf8.DecodeRune(rest)
		pw = utf16.AppendRune(pw, r)
		rest = rest[n:]
	}
	pw = append(pw, 0)
	defer clear(pw)
	var tok windows.Token
	r, _, callErr := procLogonUser.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&pw[0])),
		logon32LogonNetwork, 0, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		if errors.Is(callErr, windows.ERROR_ACCOUNT_RESTRICTION) || errors.Is(callErr, windows.ERROR_LOGON_TYPE_NOT_GRANTED) {
			return "", errLogonUnavailable
		}
		return "", callErr
	}
	defer func() { _ = tok.Close() }()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String(), nil
}
