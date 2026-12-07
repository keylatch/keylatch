//go:build !windows

package brokerd

import (
	"context"
	"errors"
	"os"

	"github.com/keylatch/keylatch/internal/brokerd/keys"
)

// IsWindowsService is false off Windows.
func IsWindowsService() bool { return false }

// RunService is unavailable off Windows.
func RunService(string, func(ctx context.Context, args []string) error) error {
	return errors.New("brokerd: Windows services only exist on Windows")
}

// RunServicePrepared is unavailable off Windows.
func RunServicePrepared(string, func() (func(ctx context.Context, args []string) error, error)) error {
	return errors.New("brokerd: Windows services only exist on Windows")
}

// NewWindowsHost returns a host that cannot install anything.
func NewWindowsHost() WinHost { return unsupportedHost{} }

type unsupportedHost struct{}

var errNotWindows = errors.New("brokerd: the Windows installer only runs on Windows")

func (unsupportedHost) Elevated() bool                                 { return false }
func (unsupportedHost) Binary(string) (string, error)                  { return "", errNotWindows }
func (unsupportedHost) SecureDir(string, string) error                 { return errNotWindows }
func (unsupportedHost) ServiceExists(string) (bool, error)             { return false, errNotWindows }
func (unsupportedHost) CreateService(ServiceSpec) error                { return errNotWindows }
func (unsupportedHost) StartService(string) error                      { return errNotWindows }
func (unsupportedHost) SetServiceAccess(string, string) error          { return errNotWindows }
func (unsupportedHost) ResolveSID(string) (string, error)              { return "", errNotWindows }
func (unsupportedHost) RootStore(string) keys.RootStore                { return keys.SealedFile{} }
func (unsupportedHost) Executable() (string, error)                    { return "", errNotWindows }
func (unsupportedHost) ProgramDir() (string, error)                    { return "", errNotWindows }
func (unsupportedHost) SecureProgramFile(*os.File) error               { return errNotWindows }
func (unsupportedHost) SecureProgramDir(string) error                  { return errNotWindows }
func (unsupportedHost) ServiceImage(string) (string, error)            { return "", errNotWindows }
func (unsupportedHost) SetServiceImage(string, string, []string) error { return errNotWindows }
func (unsupportedHost) CheckTrusted(string) error                      { return errNotWindows }
func (unsupportedHost) StopService(string) error                       { return errNotWindows }
func (unsupportedHost) GiveToAdministrators(string) error              { return errNotWindows }
func (unsupportedHost) RegisterEventSource(string) error               { return errNotWindows }
func (unsupportedHost) RemoveEventSource(string) (bool, error)         { return false, errNotWindows }
