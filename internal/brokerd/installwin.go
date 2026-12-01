package brokerd

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerd/keys"
)

// Names of the Windows broker.
const (
	// WindowsServiceName is the service, which runs as NT SERVICE\keylatch.
	WindowsServiceName = "keylatch"
	// WindowsAdminDirName holds what an administrator manages and the service
	// only reads: the public presence keys and the CNG-sealed device root. It
	// sits next to (not inside) the service-only state directory, because the
	// administrator cannot enter that one. The sealed root opens only with the
	// CNG key, whose ACL names the service.
	WindowsAdminDirName = "keylatch-admin"
)

// AdminDir returns the administrator-managed directory next to state.
func AdminDir(state string) string { return filepath.Join(filepath.Dir(state), WindowsAdminDirName) }

// Names of the secure-prompt helper.
const (
	// WindowsPromptServiceName is the on-demand LocalSystem service that shows
	// the password prompt on the secure desktop.
	WindowsPromptServiceName = "keylatch-prompt"
	// PromptServiceArg is the argument the service's command line carries, so
	// the daemon binary runs as the helper instead of the broker.
	PromptServiceArg = "keylatch-prompt-service"
	// PromptPipeFile names the file in the administrator directory that holds
	// the random part of the helper's pipe name. Only the system, the
	// administrators and the keylatch service can read it, so no user can
	// create the helper's pipe before the helper does.
	PromptPipeFile = "prompt-pipe"
)

// promptPipePrefix starts the helper's pipe name; a per-install random part
// from PromptPipeFile ends it.
const promptPipePrefix = `\\.\pipe\keylatch-prompt-`

// PromptPipeName returns the helper's pipe name recorded in adminDir.
func PromptPipeName(adminDir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(adminDir, PromptPipeFile)) //nolint:gosec // G304: the administrator directory's own file
	if err != nil {
		return "", fmt.Errorf("brokerd: read the helper's pipe name: %w; set the broker up again", err)
	}
	return promptPipeFrom(b)
}

func promptPipeFrom(b []byte) (string, error) {
	name := strings.TrimSpace(string(b))
	if !promptPipeToken.MatchString(name) {
		return "", errors.New("brokerd: the helper's pipe name is malformed; set the broker up again")
	}
	return promptPipePrefix + name, nil
}

var promptPipeToken = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ensurePromptPipeName records a random part of the helper's pipe name in
// adminDir, whose access list closes it to users, unless one is recorded.
func ensurePromptPipeName(host WinHost, adminDir string) (bool, error) {
	path := filepath.Join(adminDir, PromptPipeFile)
	if b, err := host.ReadFile(path); err == nil {
		if _, err := promptPipeFrom(b); err == nil {
			return false, nil
		}
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return false, err
	}
	if err := host.WriteFile(path, []byte(hex.EncodeToString(b)+"\n")); err != nil {
		return false, fmt.Errorf("brokerd: record the helper's pipe name: %w", err)
	}
	return true, nil
}

// PromptPipeSDDL is the security descriptor of the helper's pipe: SYSTEM, and
// the keylatch broker service with read and write on the data stream. No user can open
// it. The system is the owner, set explicitly, so the service can check who
// created the pipe without opening the helper's process.
func PromptPipeSDDL(keylatchServiceSID string) string {
	return "O:SYD:P(A;;GA;;;SY)(A;;" + pipeClientMask + ";;;" + keylatchServiceSID + ")"
}

// PromptServiceSDDL is the security descriptor of the helper's service: SYSTEM
// and administrators manage it, and only the keylatch broker service may query, start
// and stop it.
func PromptServiceSDDL(keylatchServiceSID string) string {
	return "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRPWP;;;" + keylatchServiceSID + ")"
}

// ErrNotAdmin means the installer was not run from an elevated prompt.
var ErrNotAdmin = errors.New("broker install changes system settings and needs an administrator: run it from an elevated prompt")

// ServiceSpec describes the service the installer registers.
type ServiceSpec struct {
	Name        string
	Display     string
	Description string
	Exe         string
	Args        []string
	// Account is the service account; NT SERVICE\<name> is a virtual account
	// with no password, and LocalSystem the system account.
	Account string
	// OnDemand registers the service to start only when something starts it.
	OnDemand bool
}

// WinHost is what the Windows installer needs from the machine. The real host
// calls the service control manager, the security APIs and CNG; tests replace
// it.
type WinHost interface {
	Elevated() bool
	// Binary returns the path of an installed Keylatch binary.
	Binary(name string) (string, error)
	// SecureDir creates path and applies sddl as its protected DACL.
	SecureDir(path, sddl string) error
	ServiceExists(name string) (bool, error)
	CreateService(ServiceSpec) error
	StartService(name string) error
	// SetServiceAccess replaces the security descriptor of a service, which
	// says who may start, stop and manage it.
	SetServiceAccess(name, sddl string) error
	// RootStore returns the CNG-sealed device root stored in adminDir.
	RootStore(adminDir string) keys.RootStore
	// ResolveSID returns the SID of an account name.
	ResolveSID(account string) (string, error)
	// ReadFile and WriteFile read and write a file in a directory SecureDir
	// made, whose access list the file inherits.
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte) error
}

// WindowsInstaller puts the broker on a Windows host: the state directory with
// a service-only ACL, the device root sealed by a CNG key, and the service.
// Presence needs nothing installed: the password prompt and Windows Hello run
// in the user's own session. It never replaces an existing device root.
type WindowsInstaller struct {
	Host WinHost
	Run  Runner
	// StateRoot defaults to DefaultStateRoot; AdminRoot to AdminDir(StateRoot).
	StateRoot string
	AdminRoot string
	Rand      io.Reader
	Out       io.Writer
}

// Install runs the installation. It is safe to run again.
func (in *WindowsInstaller) Install(ctx context.Context) (InstallResult, error) {
	var res InstallResult
	if !in.Host.Elevated() {
		return res, ErrNotAdmin
	}
	state := in.StateRoot
	if state == "" {
		state = DefaultStateRoot
	}
	admin := in.AdminRoot
	if admin == "" {
		admin = AdminDir(state)
	}
	daemon, err := in.Host.Binary("keylatchd.exe")
	if err != nil {
		return res, fmt.Errorf("find keylatchd: %w", err)
	}
	svcSID := ServiceSID(WindowsServiceName)
	if err := in.Host.SecureDir(state, DirSDDL(svcSID)); err != nil {
		return res, fmt.Errorf("secure %s: %w", state, err)
	}
	res.Written = append(res.Written, state)
	if err := in.Host.SecureDir(admin, AdminDirSDDL(svcSID)); err != nil {
		return res, fmt.Errorf("secure %s: %w", admin, err)
	}
	res.Written = append(res.Written, admin)

	store := in.Host.RootStore(admin)
	created, err := store.Create(in.Rand)
	if err != nil {
		return res, fmt.Errorf("create the device root: %w", err)
	}
	if created {
		res.RootCreated = true
		res.Written = append(res.Written, "device root ("+store.Name()+")")
	} else {
		res.Kept = append(res.Kept, "device root")
	}

	exists, err := in.Host.ServiceExists(WindowsServiceName)
	if err != nil {
		return res, err
	}
	if exists {
		res.Kept = append(res.Kept, "service "+WindowsServiceName)
	} else {
		if err := in.Host.CreateService(ServiceSpec{
			Name:        WindowsServiceName,
			Display:     "Keylatch broker",
			Description: "Holds the Keylatch key hierarchy, secret store, policy and audit log for the users of this machine.",
			Exe:         daemon,
			Args:        []string{"broker", "--service", "--state", state},
			Account:     `NT SERVICE\` + WindowsServiceName,
		}); err != nil {
			return res, fmt.Errorf("create the service: %w", err)
		}
		res.Written = append(res.Written, "service "+WindowsServiceName)
	}
	created, err = ensurePromptPipeName(in.Host, admin)
	if err != nil {
		return res, err
	}
	if created {
		res.Written = append(res.Written, "the helper's pipe name")
	}
	if err := in.installPromptHelper(&res, daemon, svcSID); err != nil {
		return res, err
	}
	if err := in.Host.StartService(WindowsServiceName); err != nil {
		return res, fmt.Errorf("start the service: %w", err)
	}
	return res, nil
}

// installPromptHelper registers the on-demand LocalSystem service that shows the
// password prompt on the secure desktop. The keylatch broker service starts it for
// each request; nothing else may start or stop it but an administrator. It is
// not started here.
func (in *WindowsInstaller) installPromptHelper(res *InstallResult, daemon, svcSID string) error {
	exists, err := in.Host.ServiceExists(WindowsPromptServiceName)
	if err != nil {
		return err
	}
	if exists {
		res.Kept = append(res.Kept, "service "+WindowsPromptServiceName)
	} else {
		if err := in.Host.CreateService(ServiceSpec{
			Name:        WindowsPromptServiceName,
			Display:     "Keylatch secure prompt",
			Description: "Shows the Keylatch password prompt on the secure desktop when the Keylatch service asks for it. Started on demand.",
			Exe:         daemon,
			Args:        []string{PromptServiceArg},
			Account:     "LocalSystem",
			OnDemand:    true,
		}); err != nil {
			return fmt.Errorf("create the prompt service: %w", err)
		}
		res.Written = append(res.Written, "service "+WindowsPromptServiceName)
	}
	if err := in.Host.SetServiceAccess(WindowsPromptServiceName, PromptServiceSDDL(svcSID)); err != nil {
		return fmt.Errorf("restrict who may start the prompt service: %w", err)
	}
	return nil
}

// AdminDirSDDL lets SYSTEM and administrators manage the public presence keys
// and the sealed root, and gives the service read access.
func AdminDirSDDL(serviceSID string) string {
	return "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;" + serviceSID + ")"
}

// EnrollWindows registers a user's Windows Hello key, which lets that account
// answer presence with Hello instead of its password. An administrator
// enrolls; the key lives under the account's SID.
func EnrollWindows(host WinHost, adminRoot, account string, pemBytes []byte) (string, error) {
	if !host.Elevated() {
		return "", ErrNotAdmin
	}
	sid, err := host.ResolveSID(account)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", account, err)
	}
	if !IsUserSID(sid) {
		return "", fmt.Errorf("%w: %s", ErrNotUser, sid)
	}
	// A Windows Hello key is an RSA key, and the broker verifies Hello
	// signatures with RSA only: any other key would enrol and then never match.
	pub, err := ParsePresenceKey(pemBytes)
	if err != nil {
		return "", err
	}
	if _, ok := pub.(*rsa.PublicKey); !ok {
		return "", errors.New("brokerd: a Windows Hello key is an RSA key; this one is not")
	}
	dk := DirKeys{Dir: filepath.Join(adminRoot, "presence")}
	if err := dk.EnrollNamed(sid, pemBytes); err != nil {
		return "", err
	}
	return dk.PathOf(sid), nil
}
