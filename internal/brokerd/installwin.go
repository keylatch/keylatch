package brokerd

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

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
// and stop it, and read its configuration (the program it runs).
func HelperServiceSDDL(keylatchServiceSID string) string {
	return "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCRPWP;;;" + keylatchServiceSID + ")"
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
	ProgramHost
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
	// RootStore returns the CNG-sealed device root stored in adminDir, in the
	// file WindowsRootFile.
	RootStore(adminDir string) keys.RootStore
	// GiveToAdministrators makes the Administrators the owner of path, a file or
	// directory the installer made, through a handle that does not follow a link.
	// An elevated administrator's new files belong to that administrator's own
	// account unless they are given away, and the service trusts only the
	// Administrators and SYSTEM as owners.
	GiveToAdministrators(path string) error
	// RegisterEventSource registers name as a source of the Application event log,
	// so the events a service writes under it show their text. It is not an error
	// when the source is registered already.
	RegisterEventSource(name string) error
	// RemoveEventSource removes the registration and reports whether there was
	// one; a missing one is not an error.
	RemoveEventSource(name string) (bool, error)
	// ResolveSID returns the SID of an account name.
	ResolveSID(account string) (string, error)
}

// ProgramHost is what the installer needs to copy the programs into the system
// location and to check what the services will run. Every host has it, so the
// check cannot be skipped.
type ProgramHost interface {
	// Executable is the path of the running keylatch.
	Executable() (string, error)
	// ProgramDir is the directory the programs are copied into, as the shell
	// reports the Program Files folder.
	ProgramDir() (string, error)
	// SecureProgramFile gives an open copied program to the administrators with an
	// explicit protected DACL, on the handle.
	SecureProgramFile(f *os.File) error
	// SecureProgramDir gives the directory of the copies to the administrators with an
	// explicit protected DACL.
	SecureProgramDir(path string) error
	// ServiceImage is the program an existing service runs, from its configuration.
	ServiceImage(name string) (string, error)
	// SetServiceImage points an existing service at a program and its arguments.
	SetServiceImage(name, exe string, args []string) error
	// CheckTrusted fails unless path is a program only the administrators can
	// change: under Program Files, with no user able to write it or a folder above.
	CheckTrusted(path string) error
	// StopService stops a service that is running and waits for it to stop.
	StopService(name string) error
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
	// Native is what a purge needs of Windows itself; NewWindowsNative on a real
	// host. Without it a purge leaves the profiles and the CNG key alone.
	Native WinNative

	copyWrite func(f *os.File, data []byte) error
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
	daemon, err = in.installPrograms(ctx, daemon)
	if err != nil {
		return res, err
	}
	// The services run as SYSTEM and as the broker's account: whatever they are
	// pointed at has to be a program only administrators can change.
	if err := in.Host.CheckTrusted(daemon); err != nil {
		return res, fmt.Errorf("the services would run %s, which a user could change, so no service was created or changed: %w", daemon, err)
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
	// The service checks the owner of the sealed root at every start. Only the
	// Administrators and SYSTEM may write in its directory, so a file there that an
	// administrator's own account owns was made by an administrator, and is given
	// to the group.
	if err := in.Host.GiveToAdministrators(filepath.Join(admin, WindowsRootFile)); err != nil {
		return res, fmt.Errorf("give the sealed device root to the Administrators: %w", err)
	}
	// The services write why they did not start to the Application log under their
	// own names; registered, those events show their text.
	for _, s := range windowsServices {
		if err := in.Host.RegisterEventSource(s.name); err != nil {
			return res, fmt.Errorf("register the event source of the %s service: %w", s.name, err)
		}
	}

	exists, err := in.Host.ServiceExists(WindowsServiceName)
	if err != nil {
		return res, err
	}
	var repointed []string
	brokerArgs := []string{"broker", "--service", "--state", state}
	if exists {
		res.Kept = append(res.Kept, "service "+WindowsServiceName)
		if err := in.pointService(&repointed, WindowsServiceName, daemon, brokerArgs); err != nil {
			return res, err
		}
	} else {
		if err := in.Host.CreateService(ServiceSpec{
			Name:        WindowsServiceName,
			Display:     "Keylatch broker",
			Description: "Holds the Keylatch key hierarchy, secret store, policy and audit log for the users of this machine.",
			Exe:         daemon,
			Args:        brokerArgs,
			Account:     `NT SERVICE\` + WindowsServiceName,
		}); err != nil {
			return res, fmt.Errorf("create the service: %w", err)
		}
		res.Written = append(res.Written, "service "+WindowsServiceName)
	}
	for _, h := range []helperService{promptHelper, sandboxHelper} {
		if err := in.installHelper(&res, h, daemon, svcSID, &repointed); err != nil {
			return res, err
		}
	}
	// A service that was running the old program runs it until it stops; the broker
	// is started again below, and a helper starts on its next request.
	if err := in.stopRepointed(repointed); err != nil {
		return res, err
	}
	if err := in.Host.StartService(WindowsServiceName); err != nil {
		return res, fmt.Errorf("start the service: %w", err)
	}
	return res, nil
}

// installHelper registers an on-demand LocalSystem service. The keylatch broker
// service starts it for each request; nothing else may start or stop it but an
// administrator. It is not started here.
func (in *WindowsInstaller) installHelper(res *InstallResult, h helperService, daemon, svcSID string, repointed *[]string) error {
	exists, err := in.Host.ServiceExists(h.Name)
	if err != nil {
		return err
	}
	if exists {
		res.Kept = append(res.Kept, "service "+h.Name)
		if err := in.pointService(repointed, h.Name, daemon, []string{h.Arg}); err != nil {
			return err
		}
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
	// The broker uses a key, and reads the directory, only when the Administrators
	// or SYSTEM own them.
	for _, p := range []string{dk.Dir, dk.PathOf(sid)} {
		if err := host.GiveToAdministrators(p); err != nil {
			return "", fmt.Errorf("give %s to the Administrators: %w", p, err)
		}
	}
	return dk.PathOf(sid), nil
}

// windowsServices are the services the installer registers, the broker first:
// it starts the helpers.
var windowsServices = []struct{ name, kind string }{
	{WindowsServiceName, "service"},
	{WindowsPromptServiceName, "presence helper"},
	{WindowsSandboxServiceName, "sandbox helper"},
}

// WindowsRootFile is the file of the sealed device root in the presence directory.
const WindowsRootFile = "root.sealed"

const (
	appContainerMappings = `Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings`
	appContainerKind     = "AppContainer profile"
	rootKeyKind          = "device root key"
	// windowsRootKeyName is the machine key the device root is sealed with.
	windowsRootKeyName = "KeylatchDeviceRoot"
)

// AppContainerEntry is a profile a contained run made, in the registry hive of
// the account that made it. Key is its name under the hive's Mappings key.
type AppContainerEntry struct{ Hive, Key, Name string }

// WinNative is what a purge asks of Windows that no program does: the profiles
// of contained runs and the CNG key that seals the device root. The real one is
// NewWindowsNative; tests replace it.
type WinNative interface {
	// AppContainers lists the profiles contained runs left, in the user hives
	// that are loaded, and the accounts whose hive is not loaded and so cannot be
	// looked at.
	AppContainers() (found []AppContainerEntry, unreached []string, err error)
	// DeleteAppContainer deletes a profile and says how.
	DeleteAppContainer(AppContainerEntry) (how string, err error)
	// RootKeyExists reports whether the CNG key of the device root exists.
	RootKeyExists() (bool, error)
	// DeleteRootKey deletes the CNG key of the device root as the calling account,
	// and returns ErrRootKeyRefused when the key's access list does not allow it.
	DeleteRootKey() error
}

// ErrRootKeyRefused means the device root's CNG key does not let the account
// that is purging delete it, as with a key made before administrators were
// given that right.
var ErrRootKeyRefused = errors.New("the key's access list does not let this account delete it")

// winSystem32 is a program of the system's own directory, by its path.
func winSystem32(name string) string { return filepath.Join(systemDirectory(), name) }

func (in *WindowsInstaller) dirs() (state, admin string) {
	state = in.StateRoot
	if state == "" {
		state = DefaultStateRoot
	}
	admin = in.AdminRoot
	if admin == "" {
		admin = AdminDir(state)
	}
	return state, admin
}

// Leftovers lists what of the broker is still on the host: its services and
// helpers, state, the AppContainer profiles in loaded user hives and the device
// root key. A user whose hive is not loaded cannot be looked at, so the scan
// does not cover that user's profiles; Purge says which users those are.
func (in *WindowsInstaller) Leftovers(ctx context.Context) ([]Leftover, error) {
	var out []Leftover
	for _, s := range windowsServices {
		exists, err := in.Host.ServiceExists(s.name)
		if err != nil {
			return out, err
		}
		if exists {
			out = append(out, Leftover{s.kind, s.name})
		}
	}
	state, admin := in.dirs()
	for _, d := range []string{state, admin} {
		if present(d) {
			out = append(out, Leftover{"state", d})
		}
	}
	out = append(out, in.programCopyLeftovers()...)
	if in.Native == nil {
		return out, nil
	}
	found, _, err := in.Native.AppContainers()
	if err != nil {
		return out, fmt.Errorf("list the AppContainer profiles: %w", err)
	}
	for _, e := range found {
		out = append(out, Leftover{appContainerKind, e.Name})
	}
	if exists, err := in.Native.RootKeyExists(); err != nil {
		return out, fmt.Errorf("look for the device root key: %w", err)
	} else if exists {
		out = append(out, Leftover{rootKeyKind, windowsRootKeyName})
	}
	return out, nil
}

// isLink reports a symbolic link, a junction or another reparse point.
func isLink(m fs.FileMode) bool { return m&(fs.ModeSymlink|fs.ModeIrregular) != 0 }

// removeTree removes the tree at dir. The service's ACL keeps administrators out,
// so each directory is taken and opened to them before it is read. A link in the
// tree (a junction or symbolic link) is removed itself and never entered: the
// service account could have planted one that points at a directory elsewhere.
func (in *WindowsInstaller) removeTree(ctx context.Context, dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if isLink(info.Mode()) {
		return os.Remove(dir)
	}
	if err := in.unlockDir(ctx, dir); err != nil {
		fmt.Fprintf(in.outOrDiscard(), "warning: %v\n", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		full := filepath.Join(dir, e.Name())
		ei, err := e.Info()
		switch {
		case err != nil:
			return err
		case isLink(ei.Mode()):
			if err := os.Remove(full); err != nil {
				return fmt.Errorf("remove the link %s: %w", full, err)
			}
			fmt.Fprintf(in.outOrDiscard(), "removed  link %s (not followed)\n", full)
		case ei.IsDir():
			if err := in.removeTree(ctx, full); err != nil {
				return err
			}
		}
	}
	return os.RemoveAll(dir)
}

// unlockDir takes one directory and gives the administrators full control of it,
// without following links and without touching what is below it.
func (in *WindowsInstaller) unlockDir(ctx context.Context, dir string) error {
	if _, err := in.Run.Run(ctx, nil, winSystem32("takeown.exe"), "/F", dir, "/D", "Y"); err != nil {
		return fmt.Errorf("take ownership of %s: %w", dir, err)
	}
	if _, err := in.Run.Run(ctx, nil, winSystem32("icacls.exe"), dir, "/grant", "*S-1-5-32-544:(OI)(CI)F", "/L", "/Q"); err != nil {
		return fmt.Errorf("grant administrators %s: %w", dir, err)
	}
	return nil
}

// Purge removes the services and helpers, the AppContainer profiles that contained
// runs made, the state directories and the CNG key of the device root. The
// virtual account NT SERVICE\keylatch goes with its service. Profiles in the hive
// of an account that is not signed in cannot be reached: they are named in the
// output and are not covered by the scan. It ends with Leftovers and fails when
// anything else is still there; run again after a failure it finishes the job.
func (in *WindowsInstaller) Purge(ctx context.Context) (PurgeResult, error) {
	if !in.Host.Elevated() {
		return PurgeResult{}, ErrPurgeNotPrivileged
	}
	p := &purger{out: in.Out}
	sc := winSystem32("sc.exe")
	removed := map[string]bool{}
	for _, s := range windowsServices {
		exists, err := in.Host.ServiceExists(s.name)
		switch {
		case err != nil:
			p.record(s.kind, s.name, "", "", err)
		case !exists:
			p.record(s.kind, s.name, PurgeMissing, "", nil)
		default:
			// A service that is not running fails to stop, which is no matter.
			_, _ = in.Run.Run(ctx, nil, sc, "stop", s.name)
			_, err := in.Run.Run(ctx, nil, sc, "delete", s.name)
			p.record(s.kind, s.name, PurgeRemoved, "", err)
			removed[s.name] = err == nil
		}
	}
wait:
	for deadline := time.Now().Add(unloadLimit); ; {
		var pending bool
		for _, s := range windowsServices {
			if exists, _ := in.Host.ServiceExists(s.name); exists {
				pending = true
			}
		}
		if !pending || !time.Now().Add(unloadPoll).Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			break wait
		case <-time.After(unloadPoll):
		}
	}
	for _, s := range windowsServices {
		switch had, err := in.Host.RemoveEventSource(s.name); {
		case err == nil && !had:
			p.record("event source", s.name, PurgeMissing, "", nil)
		default:
			p.record("event source", s.name, PurgeRemoved, "", err)
		}
	}
	account := `NT SERVICE\` + WindowsServiceName
	if removed[WindowsServiceName] {
		p.record("account", account, PurgeRemoved, "a virtual account: it went with its service", nil)
	} else {
		p.record("account", account, PurgeMissing, "", nil)
	}
	in.purgeNative(p)
	in.purgePrograms(p)
	state, admin := in.dirs()
	for _, d := range []string{state, admin} {
		if !present(d) {
			p.record("state", d, PurgeMissing, "", nil)
			continue
		}
		p.record("state", d, PurgeRemoved, "", in.removeTree(ctx, d))
	}
	left, err := in.Leftovers(ctx)
	if p.rootKeyKept {
		// Reported as kept with its manual step, not a failure of the purge.
		left = slices.DeleteFunc(left, func(l Leftover) bool { return l.Kind == rootKeyKind })
	}
	return p.finish(left, err)
}

// purgeNative removes the AppContainer profiles and the device root key.
func (in *WindowsInstaller) purgeNative(p *purger) {
	if in.Native == nil {
		return
	}
	found, unreached, err := in.Native.AppContainers()
	if err != nil {
		p.record(appContainerKind, "listing", "", "", err)
	}
	for _, e := range found {
		how, err := in.Native.DeleteAppContainer(e)
		p.record(appContainerKind, e.Name, PurgeRemoved, how, err)
	}
	if len(unreached) > 0 {
		p.record(appContainerKind, fmt.Sprintf("%d account(s) not signed in", len(unreached)), PurgeKept,
			"their profiles could not be looked at or removed from here (the scan does not cover them); sign those accounts in and run the purge again: "+strings.Join(unreached, ", "), nil)
	}
	switch exists, err := in.Native.RootKeyExists(); {
	case err != nil:
		p.record(rootKeyKind, windowsRootKeyName, "", "", err)
	case !exists:
		p.record(rootKeyKind, windowsRootKeyName, PurgeMissing, "", nil)
	default:
		switch err := in.Native.DeleteRootKey(); {
		case errors.Is(err, ErrRootKeyRefused):
			p.rootKeyKept = true
			p.record(rootKeyKind, windowsRootKeyName, PurgeKept, rootKeyManualStep, nil)
		default:
			p.record(rootKeyKind, windowsRootKeyName, PurgeRemoved, "", err)
		}
	}
}

// rootKeyManualStep is what to do with a key this purge may not delete.
const rootKeyManualStep = `not deleted: its access list was set by an install from before administrators could delete it. It opens nothing once the sealed root is gone. To remove it, delete the machine key ` + windowsRootKeyName + ` from a SYSTEM shell, for example: certutil -csp "Microsoft Software Key Storage Provider" -delkey ` + windowsRootKeyName

func (in *WindowsInstaller) outOrDiscard() io.Writer {
	if in.Out == nil {
		return io.Discard
	}
	return in.Out
}

// Installed reports whether the broker's service is registered.
func (in *WindowsInstaller) Installed(context.Context) (bool, error) {
	return in.Host.ServiceExists(WindowsServiceName)
}

// DaemonPath is the program the broker's service runs: the image path the service
// control manager holds, not the file next to this CLI.
func (in *WindowsInstaller) DaemonPath(ctx context.Context) (string, error) {
	out, err := in.Run.Run(ctx, nil, winSystem32("sc.exe"), "qc", WindowsServiceName)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		_, v, ok := strings.Cut(line, "BINARY_PATH_NAME")
		if !ok {
			continue
		}
		v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), ":"))
		if rest, ok := strings.CutPrefix(v, `"`); ok {
			if end := strings.Index(rest, `"`); end > 0 {
				return rest[:end], nil
			}
		}
		if f := strings.Fields(v); len(f) > 0 {
			return f[0], nil
		}
	}
	return "", errors.New("the service control manager did not report an image path")
}
