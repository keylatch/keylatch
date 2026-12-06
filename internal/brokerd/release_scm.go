package brokerd

import (
	"path"
	"strings"
)

// The Windows binding of a release is pure data, so it is kept apart from the
// calls that read the token and the service control manager.

// serviceUnitSuffix ends every unit name the broker API accepts. A Windows
// service is enrolled as "<name>.service" and is the service called <name>.
const serviceUnitSuffix = ".service"

// scmName returns the service control manager name an enrolled unit stands
// for. A name the manager could not hold (path separators) is refused.
func scmName(unit string) (string, bool) {
	name, ok := strings.CutSuffix(unit, serviceUnitSuffix)
	if !ok || name == "" || len(name) > 256 || strings.ContainsAny(name, `/\`) {
		return "", false
	}
	return name, true
}

// commandExe returns the executable a service command line starts: the quoted
// path, else the path up to the first ".exe" that ends a word (the manager
// accepts unquoted paths with spaces), else the first word.
func commandExe(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if rest, ok := strings.CutPrefix(cmd, `"`); ok {
		exe, _, _ := strings.Cut(rest, `"`)
		return exe
	}
	lower := strings.ToLower(cmd)
	for from := 0; ; {
		i := strings.Index(lower[from:], ".exe")
		if i < 0 {
			break
		}
		end := from + i + len(".exe")
		if end == len(cmd) || cmd[end] == ' ' || cmd[end] == '\t' {
			return cmd[:end]
		}
		from = end
	}
	first, _, _ := strings.Cut(cmd, " ")
	return first
}

// samePath compares two Windows file paths the way the file system does for
// the purpose of naming one executable: case-insensitively, with either
// separator, ignoring the \\?\ prefix. Empty paths never match.
func samePath(a, b string) bool {
	norm := func(p string) string {
		p = strings.ReplaceAll(p, `\`, "/")
		p = strings.TrimPrefix(p, "//?/")
		if p == "" {
			return ""
		}
		return strings.ToLower(path.Clean(p))
	}
	na, nb := norm(a), norm(b)
	return na != "" && na == nb
}

// matchService finds, among the enrollments of one connection, the record of
// the service the caller's token proves it is. The SID is the proof of the
// service account; the executable then has to be the one the manager starts
// for it, so a child the service spawned, which carries the same SID, is not
// the service. same decides whether two paths name one file. The reason is
// empty on a match.
func matchService(candidates []Enrollment, c serviceCaller, same func(a, b string) bool) (Enrollment, unitRecord, string) {
	var (
		e     Enrollment
		rec   unitRecord
		found int
	)
	for _, cand := range candidates {
		for _, r := range cand.Units {
			if r.SID == "" || !containsFold(c.ServiceSIDs, r.SID) {
				continue
			}
			e, rec = cand, r
			found++
		}
	}
	switch {
	case found == 0:
		return Enrollment{}, unitRecord{}, "no service with this SID is enrolled for the connection"
	case found > 1:
		return Enrollment{}, unitRecord{}, "more than one enrollment names this service"
	case e.Scope != "system":
		return Enrollment{}, unitRecord{}, "the service was not enrolled in the system scope"
	case c.Exe == "" || !same(c.Exe, commandExe(rec.BinaryPath)):
		return Enrollment{}, unitRecord{}, "the process is not the executable of service " + rec.Unit
	}
	return e, rec, ""
}

// aclEntry is one allow entry of a file's access list that applies to the file
// itself.
type aclEntry struct {
	SID  string
	Mask uint32
}

// Rights that change a file or a directory, or who may: write and append data
// (add files and subdirectories on a directory), extended attributes and
// attributes, delete the child of a directory, delete, change the access list,
// take ownership, and the generic write and all rights.
const writeRights uint32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000

// trustedWriters are the accounts that may change an enrolled executable and
// the directory it sits in: SYSTEM, the Administrators group and the
// TrustedInstaller service.
var trustedWriters = []string{
	"S" + "-1-5-18",
	"S" + "-1-5-32-544",
	// The per-service SID of TrustedInstaller (Windows Modules Installer). It is
	// the same on every Windows installation, because Windows derives a service
	// SID from the service's name, and it owns the system files.
	"S" + "-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
}

// untrustedWriters returns the SIDs that the entries let write, other than the
// trusted ones.
func untrustedWriters(entries []aclEntry) []string {
	var out []string
	for _, e := range entries {
		if e.Mask&writeRights != 0 && !containsFold(trustedWriters, e.SID) && !containsFold(out, e.SID) {
			out = append(out, e.SID)
		}
	}
	return out
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
