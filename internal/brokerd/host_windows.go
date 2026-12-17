package brokerd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/keylatch/keylatch/internal/brokerd/keys"
	"github.com/keylatch/keylatch/internal/onboardsys"
)

// cngKeyName is the machine key that seals the device root.
const cngKeyName = "KeylatchDeviceRoot"

// NewWindowsHost returns the machine the installer runs on.
func NewWindowsHost() WinHost { return windowsHost{} }

type windowsHost struct{}

func (windowsHost) Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func (windowsHost) Binary(name string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	p := filepath.Join(filepath.Dir(self), name)
	if info, err := os.Stat(p); err != nil || info.IsDir() {
		return "", fmt.Errorf("%s is not installed next to %s", name, filepath.Base(self))
	}
	return p, nil
}

func (windowsHost) Executable() (string, error) { return os.Executable() }

func (windowsHost) ProgramDir() (string, error) { return ProgramFilesKeylatch() }

func (windowsHost) SecureProgramFile(f *os.File) error { return SecureProgramFile(f) }

// CheckTrusted is the check the service makes of its own program when it starts.
func (windowsHost) CheckTrusted(path string) error {
	_, err := onboardsys.CheckTrustedExecutable(path)
	return err
}

func (windowsHost) SecureProgramDir(path string) error { return SecureProgramDir(path) }

// ServiceImage is the command line of a service's image path.
func (windowsHost) ServiceImage(name string) (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = s.Close() }()
	cfg, err := s.Config()
	if err != nil {
		return "", err
	}
	return cfg.BinaryPathName, nil
}

// StopService stops a service that is running and waits, for up to half a minute,
// until it has stopped.
func (windowsHost) StopService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
	}
	for deadline := time.Now().Add(30 * time.Second); ; {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("the service did not stop within 30 seconds")
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// SetServiceImage points a service at exe and its arguments, leaving the rest of
// its configuration as it is.
func (windowsHost) SetServiceImage(name, exe string, args []string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	cmd := windows.EscapeArg(exe)
	for _, a := range args {
		cmd += " " + windows.EscapeArg(a)
	}
	p, err := windows.UTF16PtrFromString(cmd)
	if err != nil {
		return err
	}
	return windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE, p, nil, nil, nil, nil, nil, nil)
}

// SecureDir makes path with an explicit owner (the Administrators) and the DACL
// sddl names, protected so nothing is inherited from ProgramData. A directory
// that is already there is used only when it is not a junction or other link and
// an administrator or SYSTEM owns it; it is refused otherwise, and neither its
// owner nor the permissions of what a link names are ever changed. The DACL is
// set through the handle that was checked. The handle is opened with the backup
// and restore privileges on, because the DACL the directory has, or gets, does
// not name the Administrators who own it.
func (windowsHost) SecureDir(path, sddl string) error {
	defer withBackupRestore()()
	h, err := openSecureDir(path, sddl)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	sd, err := winsec.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func (windowsHost) ServiceExists(name string) (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, nil
		}
		return false, err
	}
	_ = s.Close()
	return true, nil
}

func (windowsHost) CreateService(spec ServiceSpec) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	start := uint32(mgr.StartAutomatic)
	if spec.OnDemand {
		start = mgr.StartManual
	}
	s, err := m.CreateService(spec.Name, spec.Exe, mgr.Config{
		DisplayName:      spec.Display,
		Description:      spec.Description,
		StartType:        start,
		ServiceStartName: spec.Account,
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, spec.Args...)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if spec.OnDemand {
		return nil
	}
	return s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 2 * time.Second}}, 86400)
}

// SetServiceAccess replaces the DACL of a service, protected from inheritance.
func (windowsHost) SetServiceAccess(name, sddl string) error {
	sd, err := winsec.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(name, windows.SE_SERVICE,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func (windowsHost) StartService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}

func (windowsHost) RootStore(adminDir string) keys.RootStore {
	return keys.SealedFile{
		Path:   filepath.Join(adminDir, WindowsRootFile),
		Sealer: keys.CNGSealer{KeyName: cngKeyName, ServiceSID: ServiceSID(WindowsServiceName)},
	}
}

func (windowsHost) GiveToAdministrators(path string) error { return giveToAdministrators(path) }

// eventSourceKey is where the Application log keeps its registered sources.
const eventSourceKey = `SYSTEM\CurrentControlSet\Services\EventLog\Application\`

func (windowsHost) RegisterEventSource(name string) error {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, eventSourceKey+name, registry.QUERY_VALUE); err == nil {
		_ = k.Close()
		return nil
	}
	return eventlog.InstallAsEventCreate(name, eventlog.Error|eventlog.Warning|eventlog.Info)
}

func (windowsHost) RemoveEventSource(name string) (bool, error) {
	err := eventlog.Remove(name)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
		return false, nil
	}
	return false, err
}

func (windowsHost) ResolveSID(account string) (string, error) {
	sid, _, _, err := windows.LookupSID("", account)
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}
