package brokerd

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"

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

// helperService describes an on-demand LocalSystem service the keylatch
// service starts and talks to over a pipe: the secure-prompt helper and the
// sandbox helper.
type helperService struct {
	// Name is the service's name.
	Name string
	// Arg is the argument the service's command line carries, so the daemon
	// binary runs as the helper instead of the broker.
	Arg string
	// PipePrefix starts the helper's pipe name. The service picks a random
	// rest each time it starts the helper and hands it over as the start
	// argument, so no user knows the name before the helper has made the pipe,
	// and no user can make it first.
	PipePrefix  string
	Display     string
	Description string
}

// Names of the helpers.
const (
	// WindowsPromptServiceName is the on-demand LocalSystem service that shows
	// the password prompt on the secure desktop.
	WindowsPromptServiceName = "keylatch-prompt"
	// PromptServiceArg is the argument the prompt service's command line carries.
	PromptServiceArg = "keylatch-prompt-service"
	// WindowsSandboxServiceName is the on-demand LocalSystem service that starts
	// a contained run as the user it is for.
	WindowsSandboxServiceName = "keylatch-sandbox"
	// SandboxServiceArg is the argument the sandbox service's command line carries.
	SandboxServiceArg = "keylatch-sandbox-service"
)

var (
	promptHelper = helperService{
		Name: WindowsPromptServiceName, Arg: PromptServiceArg, PipePrefix: `\\.\pipe\keylatch-prompt-`,
		Display:     "Keylatch secure prompt",
		Description: "Shows the Keylatch password prompt on the secure desktop when the Keylatch service asks for it. Started on demand.",
	}
	sandboxHelper = helperService{
		Name: WindowsSandboxServiceName, Arg: SandboxServiceArg, PipePrefix: `\\.\pipe\keylatch-sandbox-`,
		Display:     "Keylatch sandbox",
		Description: "Starts a Keylatch contained run as the user it is for when the Keylatch service asks for it. Started on demand.",
	}
)

var helperPipeToken = regexp.MustCompile(`^[0-9a-f]{32}$`)

// newHelperPipeToken returns a random rest of a helper's pipe name.
func newHelperPipeToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// pipeFrom returns the helper's pipe name for a start argument, which must be
// one newHelperPipeToken made.
func (h helperService) pipeFrom(token string) (string, error) {
	if !helperPipeToken.MatchString(token) {
		return "", errors.New("brokerd: the helper was not started with a pipe name")
	}
	return h.PipePrefix + token, nil
}

// HelperPipeSDDL is the security descriptor of a helper's pipe: SYSTEM, and
// the keylatch broker service with read and write on the data stream. No user can open
// it. The system is the owner, set explicitly, so the service can check who
// created the pipe without opening the helper's process.
func HelperPipeSDDL(keylatchServiceSID string) string {
	return "O:SYD:P(A;;GA;;;SY)(A;;" + pipeClientMask + ";;;" + keylatchServiceSID + ")"
}

// HelperServiceSDDL is the security descriptor of a helper's service: SYSTEM
// and administrators manage it, and only the keylatch broker service may query, start
// and stop it.
func HelperServiceSDDL(keylatchServiceSID string) string {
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
	for _, h := range []helperService{promptHelper, sandboxHelper} {
		if err := in.installHelper(&res, h, daemon, svcSID); err != nil {
			return res, err
		}
	}
	if err := in.Host.StartService(WindowsServiceName); err != nil {
		return res, fmt.Errorf("start the service: %w", err)
	}
	return res, nil
}

// installHelper registers an on-demand LocalSystem service. The keylatch broker
// service starts it for each request; nothing else may start or stop it but an
// administrator. It is not started here.
func (in *WindowsInstaller) installHelper(res *InstallResult, h helperService, daemon, svcSID string) error {
	exists, err := in.Host.ServiceExists(h.Name)
	if err != nil {
		return err
	}
	if exists {
		res.Kept = append(res.Kept, "service "+h.Name)
	} else {
		if err := in.Host.CreateService(ServiceSpec{
			Name:        h.Name,
			Display:     h.Display,
			Description: h.Description,
			Exe:         daemon,
			Args:        []string{h.Arg},
			Account:     "LocalSystem",
			OnDemand:    true,
		}); err != nil {
			return fmt.Errorf("create the %s service: %w", h.Name, err)
		}
		res.Written = append(res.Written, "service "+h.Name)
	}
	if err := in.Host.SetServiceAccess(h.Name, HelperServiceSDDL(svcSID)); err != nil {
		return fmt.Errorf("restrict who may start the %s service: %w", h.Name, err)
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
