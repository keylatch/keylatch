//go:build windows

package oskeystore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// maxCredentialBlob is CRED_MAX_CREDENTIAL_BLOB_SIZE; Credential Manager refuses larger values.
const maxCredentialBlob = 2560

const (
	credTypeGeneric    = 1 // CRED_TYPE_GENERIC
	credPersistMachine = 2 // CRED_PERSIST_LOCAL_MACHINE: never roams with the profile
)

var (
	advapi        = windows.NewLazySystemDLL("advapi32.dll")
	procCredWrite = advapi.NewProc("CredWriteW")
	procCredRead  = advapi.NewProc("CredReadW")
	procCredDel   = advapi.NewProc("CredDeleteW")
	procCredEnum  = advapi.NewProc("CredEnumerateW")
	procCredFree  = advapi.NewProc("CredFree")
)

// credential mirrors CREDENTIALW.
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// credentialStore keeps items as generic credentials named "<service>/<account>".
type credentialStore struct{}

func platformDefault() (Store, error) { return credentialStore{}, nil }

func (credentialStore) Name() string { return "windows-credential-manager" }

func checkWindowsNames(service, account string) error {
	if err := checkNames(service, account); err != nil {
		return err
	}
	if strings.Contains(service, "/") {
		return errors.New("oskeystore: a service name cannot contain '/' in Credential Manager")
	}
	return nil
}

func freeCredential(p unsafe.Pointer) { _, _, _ = procCredFree.Call(uintptr(p)) }

func credError(op string, err error) error {
	switch {
	case errors.Is(err, windows.ERROR_NOT_FOUND):
		return ErrNotFound
	case errors.Is(err, windows.ERROR_NO_SUCH_LOGON_SESSION):
		return &UnavailableError{Reason: "no user logon session (a service account) for Credential Manager"}
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return fmt.Errorf("oskeystore: Credential Manager %s failed (error %d)", op, uint32(errno))
	}
	return fmt.Errorf("oskeystore: Credential Manager %s: %w", op, err)
}

func (credentialStore) Get(ctx context.Context, service, account string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkWindowsNames(service, account); err != nil {
		return nil, err
	}
	target, err := windows.UTF16PtrFromString(service + "/" + account)
	if err != nil {
		return nil, err
	}
	var cred *credential
	if r, _, e := procCredRead.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&cred))); r == 0 { //nolint:gosec // G103: the call takes a pointer to a Go string buffer
		return nil, credError("read", e)
	}
	defer freeCredential(unsafe.Pointer(cred))                         //nolint:gosec // G103: Credential Manager returns a C array
	blob := unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize) //nolint:gosec // G103: Credential Manager returns a C array
	out := slices.Clone(blob)
	clear(blob)
	if out == nil {
		out = []byte{}
	}
	return out, nil
}

func (credentialStore) Set(ctx context.Context, service, account string, value []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkWindowsNames(service, account); err != nil {
		return err
	}
	if err := checkCredentialLimits(service, account); err != nil {
		return err
	}
	if len(value) > maxCredentialBlob {
		return fmt.Errorf("%w: Credential Manager holds at most %d bytes", ErrTooLarge, maxCredentialBlob)
	}
	target, err := windows.UTF16PtrFromString(service + "/" + account)
	if err != nil {
		return err
	}
	user, err := windows.UTF16PtrFromString(account)
	if err != nil {
		return err
	}
	cred := credential{
		Type:               credTypeGeneric,
		TargetName:         target,
		CredentialBlobSize: uint32(len(value)), //nolint:gosec // G115: the length is at most maxCredentialBlob
		Persist:            credPersistMachine,
		UserName:           user,
	}
	if len(value) > 0 {
		cred.CredentialBlob = &value[0]
	}
	if r, _, e := procCredWrite.Call(uintptr(unsafe.Pointer(&cred)), 0); r == 0 { //nolint:gosec // G103: the call takes a pointer to the credential
		return credError("write", e)
	}
	return nil
}

func (credentialStore) Delete(ctx context.Context, service, account string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkWindowsNames(service, account); err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(service + "/" + account)
	if err != nil {
		return err
	}
	if r, _, e := procCredDel.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0); r == 0 { //nolint:gosec // G103: the call takes a pointer to the target name
		return credError("delete", e)
	}
	return nil
}

func (credentialStore) List(ctx context.Context, service string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkWindowsNames(service, "-"); err != nil {
		return nil, err
	}
	filter, err := windows.UTF16PtrFromString(service + "/*")
	if err != nil {
		return nil, err
	}
	var count uint32
	var creds **credential
	r, _, e := procCredEnum.Call(uintptr(unsafe.Pointer(filter)), 0, uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&creds))) //nolint:gosec // G103: the call takes pointers to its out parameters
	if r == 0 {
		if errors.Is(e, windows.ERROR_NOT_FOUND) {
			return []string{}, nil
		}
		return nil, credError("list", e)
	}
	defer freeCredential(unsafe.Pointer(creds)) //nolint:gosec // G103: the buffer is freed through the API that allocated it
	accounts := []string{}
	for _, c := range unsafe.Slice(creds, count) { //nolint:gosec // G103: Credential Manager returns a C array
		// Enumeration returns the values too; they are wiped without being read.
		clear(unsafe.Slice(c.CredentialBlob, c.CredentialBlobSize)) //nolint:gosec // G103: the blob is wiped in place
		if acct, ok := strings.CutPrefix(windows.UTF16PtrToString(c.TargetName), service+"/"); ok {
			accounts = append(accounts, acct)
		}
	}
	slices.Sort(accounts)
	return accounts, nil
}
