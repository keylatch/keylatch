package brokerd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
)

// A macOS service is released its connection by who it is: the hidden account
// it runs as (the uid the kernel attests for the connection), the executable
// the LaunchDaemon starts for it, and, when it can be had, the code-signing
// requirement the running process satisfies. This file holds the parts that
// need no macOS: the account and property list the broker's CLI creates, what
// the broker records about them, and how a caller is matched to a record.

const (
	macServiceAccountPrefix = "_kl_svc_"
	macServiceLabelPrefix   = "dev.keylatch.svc."
	macLaunchDaemonsDir     = "Library/LaunchDaemons"
	// macPlistMax bounds the property list the broker reads.
	macPlistMax = 1 << 20
)

// Fixed locations of the tools the service accounts are managed with: the PATH
// belongs to the caller.
const (
	macDscl      = "/usr/bin/dscl"
	macLaunchctl = "/bin/launchctl"
	macTee       = "/usr/bin/tee"
	macChown     = "/usr/sbin/chown"
	macChmod     = "/bin/chmod"
	macRm        = "/bin/rm"
)

// macServicesUninstall is the command of an uninstall that removes every
// service the broker's CLI created: its job, property list, account and group.
const macServicesUninstall = `for u in $(dscl . -list /Users | grep '^` + macServiceAccountPrefix + `'); do launchctl bootout system/` + macServiceLabelPrefix + `${u#` + macServiceAccountPrefix + `}; rm -f /` + macLaunchDaemonsDir + `/` + macServiceLabelPrefix + `${u#` + macServiceAccountPrefix + `}.plist; dscl . -delete /Users/$u; dscl . -delete /Groups/$u; done`

var macServiceNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,22}$`)

// ErrMacServiceExists means the account or the property list of a service is
// already there.
var ErrMacServiceExists = errors.New("the service account or its LaunchDaemon already exists")

// MacServiceName returns the service an enrolled unit "<name>.service" stands
// for. The account name `_kl_svc_<name>` has to fit the 31 characters macOS
// allows.
func MacServiceName(unit string) (string, error) {
	name, ok := strings.CutSuffix(unit, serviceUnitSuffix)
	if !ok || !macServiceNamePattern.MatchString(name) {
		return "", fmt.Errorf("%q is not a macOS service name: use <name>.service with 1 to 23 lowercase letters, digits or underscores, starting with a letter", unit)
	}
	return name, nil
}

// MacServiceAccount is the hidden account a service runs as.
func MacServiceAccount(name string) string { return macServiceAccountPrefix + name }

// MacServiceLabel is the launchd label of a service.
func MacServiceLabel(name string) string { return macServiceLabelPrefix + name }

func macServicePlistPath(root, name string) string {
	return filepath.Join(root, macLaunchDaemonsDir, MacServiceLabel(name)+".plist")
}

// macServiceUID reports whether uid lies in the range service accounts are
// created in. Those accounts are served a release and nothing else.
func macServiceUID(uid uint32) bool { return uid >= macFirstSvcID && uid <= macLastSvcID }

// MacFirstUserUID is the lowest UID macOS gives a person's account. Hidden
// service accounts sit below it, so they never reach a user partition.
const MacFirstUserUID = 500

// macUserUID admits the accounts macOS creates for people: 501 and up for
// accounts made in System Settings, up to the broker's general upper bound.
// Accounts above that bound are not served.
func macUserUID(uid uint32) bool { return uid >= MacFirstUserUID && uid <= DefaultMaxUID }

const macPlistHeader = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
`

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// macServicePlist is the LaunchDaemon of a service: it starts the program as
// the service's account, at load, and again after a failure. It is the only
// form the broker accepts, so a property list carries nothing else (no other
// program key, no watched paths, no other account).
func macServicePlist(name string, program []string) []byte {
	var b bytes.Buffer
	b.WriteString(macPlistHeader)
	fmt.Fprintf(&b, "  <key>Label</key>\n  <string>%s</string>\n", xmlText(MacServiceLabel(name)))
	fmt.Fprintf(&b, "  <key>UserName</key>\n  <string>%s</string>\n", xmlText(MacServiceAccount(name)))
	fmt.Fprintf(&b, "  <key>GroupName</key>\n  <string>%s</string>\n", xmlText(MacServiceAccount(name)))
	b.WriteString("  <key>ProgramArguments</key>\n  <array>\n")
	for _, a := range program {
		fmt.Fprintf(&b, "    <string>%s</string>\n", xmlText(a))
	}
	b.WriteString("  </array>\n")
	b.WriteString("  <key>RunAtLoad</key>\n  <true/>\n")
	b.WriteString("  <key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n")
	b.WriteString("</dict>\n</plist>\n")
	return b.Bytes()
}

// macPlistProgram reads the ProgramArguments of a property list.
func macPlistProgram(body []byte) ([]string, error) {
	d := xml.NewDecoder(bytes.NewReader(body))
	lastKey := ""
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the property list has no ProgramArguments")
		}
		if err != nil {
			return nil, fmt.Errorf("the property list is not valid: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "key":
			if err := d.DecodeElement(&lastKey, &start); err != nil {
				return nil, err
			}
		case "array":
			if lastKey != "ProgramArguments" {
				if err := d.Skip(); err != nil {
					return nil, err
				}
				continue
			}
			var args []string
			for {
				tok, err := d.Token()
				if err != nil {
					return nil, fmt.Errorf("the property list is not valid: %w", err)
				}
				switch t := tok.(type) {
				case xml.StartElement:
					var s string
					if t.Name.Local != "string" {
						return nil, errors.New("ProgramArguments holds something other than strings")
					}
					if err := d.DecodeElement(&s, &t); err != nil {
						return nil, err
					}
					args = append(args, s)
				case xml.EndElement:
					if len(args) == 0 {
						return nil, errors.New("ProgramArguments is empty")
					}
					return args, nil
				}
			}
		}
	}
}

// MacServices creates and removes the hidden accounts and LaunchDaemons of
// macOS services. Every change goes through Run, which the CLI runs as root.
type MacServices struct {
	Run Runner
	// Root is the filesystem root; "/" on a real host.
	Root string
	// Lock serialises account creation between processes: ids are handed out
	// from a listing, so two creations at once could be given the same one.
	// Nil takes no lock.
	Lock func(ctx context.Context) (unlock func(), err error)
}

func (m MacServices) accountExists(ctx context.Context, account string) bool {
	_, err := m.Run.Run(ctx, nil, macDscl, ".", "-read", "/Users/"+account, "UniqueID")
	return err == nil
}

func (m MacServices) groupExists(ctx context.Context, account string) bool {
	_, err := m.Run.Run(ctx, nil, macDscl, ".", "-read", "/Groups/"+account, "PrimaryGroupID")
	return err == nil
}

// Exists reports whether a service has an account, a group or a property list,
// so that what an earlier attempt left behind is never adopted.
func (m MacServices) Exists(ctx context.Context, name string) bool {
	if _, err := os.Lstat(macServicePlistPath(m.Root, name)); err == nil {
		return true
	}
	account := MacServiceAccount(name)
	return m.accountExists(ctx, account) || m.groupExists(ctx, account)
}

// checkMacProgramArgs refuses a control character, which a property list or a
// command line should never carry.
func checkMacProgramArgs(program []string) error {
	for _, a := range program {
		for _, r := range a {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("the program arguments hold a control character (%U); remove it", r)
			}
		}
	}
	return nil
}

// ReadPlist returns the property list a service has now.
func (m MacServices) ReadPlist(name string) ([]byte, error) {
	return os.ReadFile(macServicePlistPath(m.Root, name)) //nolint:gosec // G304: a LaunchDaemon property list
}

// Create makes the hidden account of a service and the root-owned property
// list that starts program as it, without loading it. With replace, an account
// that is already there is kept, its job stopped, and the property list
// written again; without it, an existing account or property list is an
// error. A failure removes what this call made.
func (m MacServices) Create(ctx context.Context, name string, program []string, replace bool) (err error) {
	if !macServiceNamePattern.MatchString(name) {
		return fmt.Errorf("%q is not a macOS service name", name)
	}
	if len(program) == 0 || !filepath.IsAbs(program[0]) {
		return errors.New("the program of a service has to be named by its absolute path")
	}
	if err := checkMacProgramArgs(program); err != nil {
		return err
	}
	if m.Lock != nil {
		unlock, err := m.Lock(ctx)
		if err != nil {
			return fmt.Errorf("take the service account lock: %w", err)
		}
		defer unlock()
	}
	account := MacServiceAccount(name)
	exists := m.Exists(ctx, name)
	if exists && !replace {
		return fmt.Errorf("%s: %w", name, ErrMacServiceExists)
	}
	if exists {
		m.unload(ctx, name)
	} else {
		defer func() {
			if err != nil {
				err = errors.Join(err, m.Remove(ctx, name))
			}
		}()
	}
	if !m.accountExists(ctx, account) {
		if err := m.createAccount(ctx, account); err != nil {
			return err
		}
	}
	return m.WritePlist(ctx, name, macServicePlist(name, program))
}

// WritePlist puts body in place as the root-owned property list of a service.
// launchd refuses one another account can write.
func (m MacServices) WritePlist(ctx context.Context, name string, body []byte) error {
	plist := macServicePlistPath(m.Root, name)
	if _, err := m.Run.Run(ctx, body, macTee, plist); err != nil {
		return fmt.Errorf("write %s: %w", plist, err)
	}
	for _, c := range [][]string{{macChown, "root:wheel", plist}, {macChmod, "644", plist}} {
		if _, err := m.Run.Run(ctx, nil, c[0], c[1:]...); err != nil {
			return fmt.Errorf("secure %s: %w", plist, err)
		}
	}
	return nil
}

// createAccount makes the hidden group and account in the service id range, no
// login shell, no home, no password.
func (m MacServices) createAccount(ctx context.Context, account string) error {
	if m.groupExists(ctx, account) {
		return fmt.Errorf("the group %s exists without its account; delete it first (sudo dscl . -delete /Groups/%s)", account, account)
	}
	users, groups, err := m.listIDs(ctx)
	if err != nil {
		return err
	}
	id, err := freeServiceID(users, groups)
	if err != nil {
		return err
	}
	sid := strconv.Itoa(id)
	for _, c := range [][]string{
		{".", "-create", "/Groups/" + account},
		{".", "-create", "/Groups/" + account, "PrimaryGroupID", sid},
		{".", "-create", "/Groups/" + account, "RealName", "Keylatch service"},
		{".", "-create", "/Users/" + account},
		{".", "-create", "/Users/" + account, "UniqueID", sid},
		{".", "-create", "/Users/" + account, "PrimaryGroupID", sid},
		{".", "-create", "/Users/" + account, "UserShell", "/usr/bin/false"},
		{".", "-create", "/Users/" + account, "RealName", "Keylatch service"},
		{".", "-create", "/Users/" + account, "NFSHomeDirectory", "/var/empty"},
		{".", "-create", "/Users/" + account, "IsHidden", "1"},
		{".", "-create", "/Users/" + account, "Password", "*"},
	} {
		if _, err := m.Run.Run(ctx, nil, macDscl, c...); err != nil {
			return fmt.Errorf("create the %s account: %w", account, err)
		}
	}
	// Something outside this lock may have taken the id meanwhile: the
	// account must be the only one that holds it, or it would share a uid.
	users, groups, err = m.listIDs(ctx)
	if err != nil {
		return err
	}
	if n := idHolders(users, id, account) + idHolders(groups, id, account); n > 0 {
		return fmt.Errorf("the id %d given to %s is also held by another account or group; enroll again", id, account)
	}
	return nil
}

// listIDs lists the user and group ids the directory holds.
func (m MacServices) listIDs(ctx context.Context) (users, groups string, err error) {
	u, err := m.Run.Run(ctx, nil, macDscl, ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return "", "", fmt.Errorf("list accounts: %w", err)
	}
	g, err := m.Run.Run(ctx, nil, macDscl, ".", "-list", "/Groups", "PrimaryGroupID")
	if err != nil {
		return "", "", fmt.Errorf("list groups: %w", err)
	}
	return string(u), string(g), nil
}

// idHolders counts the entries of a "name id" listing, other than name, that
// hold id.
func idHolders(listing string, id int, name string) int {
	n := 0
	for _, line := range strings.Split(listing, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] == name {
			continue
		}
		if v, err := strconv.Atoi(f[len(f)-1]); err == nil && v == id {
			n++
		}
	}
	return n
}

// Load starts the service: launchd reads the property list and runs the
// program as the service's account.
func (m MacServices) Load(ctx context.Context, name string) error {
	if _, err := m.Run.Run(ctx, nil, macLaunchctl, "bootstrap", "system", macServicePlistPath(m.Root, name)); err != nil {
		return fmt.Errorf("load the LaunchDaemon of %s: %w", name, err)
	}
	return nil
}

// unload stops the service. A job that is not loaded is not an error.
func (m MacServices) unload(ctx context.Context, name string) {
	_, _ = m.Run.Run(ctx, nil, macLaunchctl, "bootout", "system/"+MacServiceLabel(name))
}

// Remove stops a service and deletes its property list, account and group.
// What is not there is skipped; the first failure of the rest is returned
// after the others were tried.
func (m MacServices) Remove(ctx context.Context, name string) error {
	account := MacServiceAccount(name)
	m.unload(ctx, name)
	var errs []error
	if _, err := m.Run.Run(ctx, nil, macRm, "-f", macServicePlistPath(m.Root, name)); err != nil {
		errs = append(errs, fmt.Errorf("remove the LaunchDaemon: %w", err))
	}
	if m.accountExists(ctx, account) {
		if _, err := m.Run.Run(ctx, nil, macDscl, ".", "-delete", "/Users/"+account); err != nil {
			errs = append(errs, fmt.Errorf("delete the %s account: %w", account, err))
		}
	}
	if _, err := m.Run.Run(ctx, nil, macDscl, ".", "-read", "/Groups/"+account, "PrimaryGroupID"); err == nil {
		if _, err := m.Run.Run(ctx, nil, macDscl, ".", "-delete", "/Groups/"+account); err != nil {
			errs = append(errs, fmt.Errorf("delete the %s group: %w", account, err))
		}
	}
	return errors.Join(errs...)
}

// macStat is what the broker needs to know about the owner and the mode of a
// file.
type macStat struct {
	UID, GID uint32
	Mode     fs.FileMode
}

// macFiles is the file system the inspector reads. Stat does not follow a
// symbolic link; programs are resolved first.
type macFiles interface {
	Stat(path string) (macStat, error)
	Resolve(path string) (string, error)
	Head(path string, n int) ([]byte, error)
	Read(path string, max int) ([]byte, error)
	Hash(path string) (string, error)
}

// macInspector reads a macOS service's state: its account, the property list
// and the programs it runs.
type macInspector struct {
	Run   Runner
	Root  string
	Files macFiles

	reqs sync.Map // executable SHA-256 -> code requirement
}

// Inspect describes the service "<name>.service" as it is now. It refuses a
// service whose property list is not the one the CLI writes, or whose programs
// or directories above them a user other than root can change: anyone able to
// replace them, or add a file the program loads, would be released the
// credential.
func (m *macInspector) Inspect(ctx context.Context, scope string, _ uint32, unit string) (UnitInfo, error) {
	if scope != "system" {
		return UnitInfo{}, fmt.Errorf("%s: macOS services belong to the system scope", unit)
	}
	name, err := MacServiceName(unit)
	if err != nil {
		return UnitInfo{}, err
	}
	account := MacServiceAccount(name)
	uid, err := m.accountUID(ctx, account)
	if err != nil {
		return UnitInfo{}, fmt.Errorf("service %s: %w", name, err)
	}
	plist := macServicePlistPath(m.Root, name)
	if err := m.rootOwnedFile(plist); err != nil {
		return UnitInfo{}, fmt.Errorf("service %s: %w", name, err)
	}
	if err := m.rootOwnedChain(filepath.Dir(plist)); err != nil {
		return UnitInfo{}, fmt.Errorf("service %s: %w", name, err)
	}
	body, err := m.Files.Read(plist, macPlistMax)
	if err != nil {
		return UnitInfo{}, fmt.Errorf("service %s: read the LaunchDaemon: %w", name, err)
	}
	args, err := macPlistProgram(body)
	if err != nil {
		return UnitInfo{}, fmt.Errorf("service %s: %w", name, err)
	}
	if err := checkMacProgramArgs(args); err != nil {
		return UnitInfo{}, fmt.Errorf("service %s: %w", name, err)
	}
	if !bytes.Equal(body, macServicePlist(name, args)) {
		return UnitInfo{}, fmt.Errorf("service %s: the LaunchDaemon is not the property list keylatch writes for it (another key, account or label); enroll the service again", name)
	}
	prog, err := m.program(args)
	if err != nil {
		return UnitInfo{}, fmt.Errorf("service %s: %w", name, err)
	}
	info := UnitInfo{
		FragmentPath: plist, ExecStart: strings.Join(args, " "),
		BinaryPath: prog.binary, BinarySHA256: prog.binarySHA,
		ScriptPath: prog.script, ScriptSHA256: prog.scriptSHA,
		Account: account, AccountUID: uid,
	}
	if prog.script == "" {
		if info.CodeRequirement, err = m.requirement(ctx, prog.binary, prog.binarySHA); err != nil {
			return UnitInfo{}, fmt.Errorf("service %s: %w", name, err)
		}
	}
	h := sha256.New()
	for _, f := range []string{name, account, strconv.FormatUint(uint64(uid), 10), string(body), info.BinaryPath, info.BinarySHA256, info.ScriptPath, info.ScriptSHA256, info.CodeRequirement} {
		fmt.Fprintf(h, "%d:%s", len(f), f)
	}
	info.SHA256 = hex.EncodeToString(h.Sum(nil))
	return info, nil
}

// accountUID reads the uid of a service account and refuses one outside the
// service range.
func (m *macInspector) accountUID(ctx context.Context, account string) (uint32, error) {
	out, err := m.Run.Run(ctx, nil, macDscl, ".", "-read", "/Users/"+account, "UniqueID")
	if err != nil {
		return 0, fmt.Errorf("the account %s does not exist", account)
	}
	_, v, ok := strings.Cut(strings.TrimSpace(string(out)), ":")
	n, perr := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
	if !ok || perr != nil || !macServiceUID(uint32(n)) {
		return 0, fmt.Errorf("the account %s is not in the service id range %d to %d", account, macFirstSvcID, macLastSvcID)
	}
	list, err := m.Run.Run(ctx, nil, macDscl, ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return 0, fmt.Errorf("list accounts: %w", err)
	}
	if idHolders(string(list), int(n), account) > 0 {
		return 0, fmt.Errorf("the id %d of %s is held by another account too; a release could not tell them apart", n, account)
	}
	return uint32(n), nil
}

// macProgram is what a service's ProgramArguments start: an executable, or an
// interpreter and the script it runs.
type macProgram struct {
	binary, binarySHA string
	script, scriptSHA string
}

// macInterpreters are the programs that run a script named on their command
// line.
var macInterpreters = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "csh": true, "tcsh": true, "fish": true,
	"ruby": true, "perl": true, "node": true, "deno": true, "bun": true, "php": true, "lua": true, "Rscript": true, "osascript": true,
}

func isMacInterpreter(path string) bool {
	base := filepath.Base(path)
	return macInterpreters[base] || strings.HasPrefix(base, "python")
}

// program finds what args start and pins it. A script run through its
// "#!" line, or named after an interpreter, is pinned by its own digest and
// the interpreter's.
func (m *macInspector) program(args []string) (macProgram, error) {
	first := args[0]
	if !filepath.IsAbs(first) {
		return macProgram{}, fmt.Errorf("the program %q has to be named by its absolute path", first)
	}
	resolved, err := m.Files.Resolve(first)
	if err != nil {
		return macProgram{}, fmt.Errorf("the program %s: %w", first, err)
	}
	head, err := m.Files.Head(resolved, 256)
	if err != nil {
		return macProgram{}, fmt.Errorf("read %s: %w", resolved, err)
	}
	var binary, script string
	switch {
	case bytes.HasPrefix(head, []byte("#!")):
		line, _, _ := strings.Cut(string(head[2:]), "\n")
		fields := strings.Fields(line)
		if len(fields) == 0 || !filepath.IsAbs(fields[0]) || filepath.Base(fields[0]) == "env" {
			return macProgram{}, fmt.Errorf("%s names its interpreter by %q; the interpreter has to be an absolute path, not found through env", resolved, strings.TrimSpace(line))
		}
		binary, script = fields[0], resolved
	case isMacInterpreter(resolved) || isMacInterpreter(first):
		binary = resolved
		s, err := scriptArgument(args[1:])
		if err != nil {
			return macProgram{}, err
		}
		script = s
	default:
		binary = resolved
	}
	if binary != resolved {
		if binary, err = m.Files.Resolve(binary); err != nil {
			return macProgram{}, fmt.Errorf("the interpreter: %w", err)
		}
	}
	if script != "" && script != resolved {
		if script, err = m.Files.Resolve(script); err != nil {
			return macProgram{}, fmt.Errorf("the script: %w", err)
		}
	}
	p := macProgram{binary: binary, script: script}
	for _, f := range []struct {
		path string
		sum  *string
	}{{binary, &p.binarySHA}, {script, &p.scriptSHA}} {
		if f.path == "" {
			continue
		}
		if err := m.rootOwnedFile(f.path); err != nil {
			return macProgram{}, err
		}
		if err := m.rootOwnedChain(filepath.Dir(f.path)); err != nil {
			return macProgram{}, err
		}
		if *f.sum, err = m.Files.Hash(f.path); err != nil {
			return macProgram{}, fmt.Errorf("read %s: %w", f.path, err)
		}
	}
	return p, nil
}

// scriptArgument returns the script an interpreter is given: the first
// argument that is not an option. Inline code (-c, -e) is part of the property
// list, which is pinned as a whole; a module run by name (-m) or a script
// named relatively cannot be pinned and is refused.
func scriptArgument(args []string) (string, error) {
	for _, a := range args {
		switch {
		case a == "-c" || a == "-e":
			return "", nil
		case a == "-m":
			return "", errors.New("a program run by module name (-m) cannot be pinned; run a script by its absolute path")
		case strings.HasPrefix(a, "-"):
		case filepath.IsAbs(a):
			return a, nil
		default:
			return "", fmt.Errorf("the script %q has to be named by its absolute path", a)
		}
	}
	return "", nil
}

// rootOwnedFile refuses a regular file that is not root's alone to change: not
// owned by root, or writable by any group but wheel or by anyone.
func (m *macInspector) rootOwnedFile(path string) error {
	st, err := m.Files.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode.IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return checkRootOwned(path, st)
}

// rootOwnedChain checks a directory and every directory above it.
func (m *macInspector) rootOwnedChain(dir string) error {
	for {
		st, err := m.Files.Stat(dir)
		if err != nil {
			return err
		}
		if !st.Mode.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		if err := checkRootOwned(dir, st); err != nil {
			return err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

func checkRootOwned(path string, st macStat) error {
	switch {
	case st.UID != 0:
		return fmt.Errorf("%s is owned by uid %d; an enrolled service has to live where only root can write", path, st.UID)
	case st.Mode.Perm()&0o002 != 0:
		return fmt.Errorf("%s can be written by anyone; an enrolled service has to live where only root can write", path)
	case st.Mode.Perm()&0o020 != 0 && st.GID != 0:
		return fmt.Errorf("%s can be written by group %d; an enrolled service has to live where only root can write", path, st.GID)
	}
	return nil
}

// requirement returns the designated requirement of an executable: a team and
// identifier requirement for a binary signed with a certificate, a cdhash
// requirement for an ad-hoc signed one, which changes with every build. A
// binary with no signature has none, and is pinned by its digest alone. The
// answer is kept for the digest it was read for.
func (m *macInspector) requirement(ctx context.Context, path, sum string) (string, error) {
	if v, ok := m.reqs.Load(sum); ok {
		return v.(string), nil
	}
	req, err := MacRequirement(ctx, m.Run, path)
	if err != nil {
		return "", fmt.Errorf("read the code requirement of %s: %w", path, err)
	}
	m.reqs.Store(sum, req)
	return req, nil
}

// MacRequirement returns the code requirement an enrolled program will be
// pinned to, "" for a binary that is not signed at all.
func MacRequirement(ctx context.Context, run Runner, program string) (string, error) {
	req, err := (&Codesign{Run: run}).DesignatedRequirement(ctx, program)
	if err != nil && strings.Contains(err.Error(), "not signed at all") {
		return "", nil
	}
	return req, err
}

// MacPin says what pins a service's program, for the person enrolling it: the
// code requirement of a signed binary (a cdhash requirement names one build,
// so it changes whenever the program is rebuilt), the digest of an unsigned
// one, or the digests of a script and its interpreter. It reads what the
// broker will read when it enrolls the program.
func MacPin(ctx context.Context, run Runner, program []string) (string, error) {
	if len(program) == 0 {
		return "", errors.New("no program")
	}
	head := make([]byte, 2)
	if f, err := os.Open(program[0]); err == nil { //nolint:gosec // G304: the program being enrolled
		_, _ = io.ReadFull(f, head)
		_ = f.Close()
	}
	if bytes.Equal(head, []byte("#!")) || isMacInterpreter(program[0]) {
		return "pinned by the SHA-256 of the script and of its interpreter; editing either stops the release", nil
	}
	req, err := MacRequirement(ctx, run, program[0])
	switch {
	case err != nil:
		return "", err
	case req == "":
		return "the program is not code signed, so it is pinned by its SHA-256; replacing it stops the release", nil
	case strings.Contains(req, "cdhash H\""):
		return "pinned to the code requirement " + req + ". That names this build of the program only: it changes with every rebuild, and the service is refused until it is enrolled again. A program signed with a certificate keeps its requirement across builds", nil
	}
	return "pinned to the code requirement " + req, nil
}

// matchMacService finds, among the enrollments of one connection, the record
// of the service whose account the kernel attests for the caller. The uid
// names the account; the process then has to be the program the LaunchDaemon
// starts for it (or its script), so another program run under that account
// is not the service. same decides whether two paths name one file. The reason
// is empty on a match.
func matchMacService(candidates []Enrollment, c serviceCaller, same func(a, b string) bool) (Enrollment, unitRecord, string) {
	if !macServiceUID(c.UID) {
		return Enrollment{}, unitRecord{}, "the caller does not run as a service account"
	}
	// A service is started by launchd, so launchd is its parent; a process
	// that another process of the account started is not the service.
	if c.ParentPID != 1 {
		return Enrollment{}, unitRecord{}, "the process was not started by launchd"
	}
	var (
		e     Enrollment
		rec   unitRecord
		found int
	)
	for _, cand := range candidates {
		for _, r := range cand.Units {
			if r.Account == "" || r.AccountUID != c.UID {
				continue
			}
			e, rec = cand, r
			found++
		}
	}
	switch {
	case found == 0:
		return Enrollment{}, unitRecord{}, "no service with this account is enrolled for the connection"
	case found > 1:
		return Enrollment{}, unitRecord{}, "more than one enrollment names this service"
	case e.Scope != "system":
		return Enrollment{}, unitRecord{}, "the service was not enrolled in the system scope"
	case c.Exe == "" && rec.CodeRequirement != "":
		// The kernel does not tell a daemon of another account where every
		// process was started from. The running code is then judged by the
		// requirement against the audit token, which does not depend on it.
	case c.Exe == "" || !(same(c.Exe, rec.BinaryPath) || rec.ScriptPath != "" && same(c.Exe, rec.ScriptPath)):
		return Enrollment{}, unitRecord{}, "the process is not the program of service " + rec.Unit
	}
	return e, rec, ""
}

// bindMacService finds the enrollment a macOS service proves it holds: the
// uid of the connection names the service account, the process has to be the
// program the LaunchDaemon starts, the service must still be as it was
// enrolled (property list, account and programs by digest), and the running
// code has to satisfy the code requirement pinned at enrollment. check judges
// that requirement for the audit token of the caller. A refusal is audited and
// returned as the response.
func (s *Server) bindMacService(ctx context.Context, c serviceCaller, res callerkind.Result, req brokerapi.Request,
	same func(a, b string) bool, check func(audit []byte, requirement string) error,
) (Enrollment, string, *brokerapi.Response) {
	sr := req.Service
	deny := func(reason string) (Enrollment, string, *brokerapi.Response) {
		r := s.denyService(ctx, res, c, sr.Connection, reason)
		return Enrollment{}, "", &r
	}
	candidates := s.services().named(sr.Connection)
	if len(candidates) == 0 {
		return deny("no service is enrolled for the connection")
	}
	e, rec, why := matchMacService(candidates, c, same)
	if why != "" {
		return deny(why)
	}
	if why := (&admin{s: s}).unitDrift(ctx, e, rec); why != "" {
		return deny(rec.Unit + ": " + why)
	}
	if rec.CodeRequirement != "" {
		if err := check(c.Audit, rec.CodeRequirement); err != nil {
			return deny(rec.Unit + ": the process does not satisfy the pinned code requirement: " + err.Error())
		}
	}
	return e, rec.Unit, nil
}

// sameFile reports whether two paths name one file.
func sameFile(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	return err == nil && os.SameFile(fa, fb)
}
