//go:build windows && keylatch_ci_presence

package winprompt

// This file exists only in a build made with -tags keylatch_ci_presence, which
// the broker CI uses on a hosted runner, where no one can answer the prompt on
// the secure desktop. Release builds never set the tag, and the release check
// proves testPresenceAnswer is not in a release daemon.
//
// The build replaces only the person at the prompt: the answer is the
// requester's password, which the harness puts in a file that only SYSTEM and
// Administrators can change, and the service checks it with LogonUserW as it
// checks a typed one. Everything else, the helper, its pipes and the account
// check, is the release path.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"unsafe"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"
)

// testAnswerDirName is the directory under ProgramData that holds the answer,
// and testAnswerFile the file in it.
const (
	testAnswerDirName = "keylatch-ci-presence"
	testAnswerFile    = "answer"
	maxTestAnswer     = 1 << 10
)

// errTestAnswerUnsafe means the answer, or its directory, is not one only
// SYSTEM and Administrators control.
var errTestAnswerUnsafe = errors.New("winprompt: the test presence answer is not controlled by SYSTEM and Administrators only")

// NewPrompter returns the prompt the prompt program uses: the test answer when
// the harness has put one in place, and the prompt a person answers when there
// is none.
func NewPrompter() Prompter {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return systemPrompter()
	}
	return testAnswer{dir: filepath.Join(pd, testAnswerDirName), fallback: systemPrompter()}
}

// testAnswer answers with the test answer in dir, or asks fallback when there
// is none. An answer that is there but unsafe is an error, never the fallback.
type testAnswer struct {
	dir      string
	fallback Prompter
}

// Prompt implements Prompter.
func (a testAnswer) Prompt(ctx context.Context, account, text string) ([]byte, error) {
	pw, err := testPresenceAnswer(a.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return a.fallback.Prompt(ctx, account, text)
	}
	return pw, err
}

// testPresenceAnswer reads the answer in dir. The directory and the file are
// opened without following a reparse point, and each must be owned by SYSTEM
// or Administrators and grant access to no one else; the file must have one
// name only. The directory stays open, without delete sharing, while the file
// is read, so it cannot be swapped meanwhile. It is not inlined, so the release
// check can find it in a binary's symbols.
//
//go:noinline
func testPresenceAnswer(dir string) ([]byte, error) {
	d, err := openNoReparse(dir, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(d) }()
	if err := adminOnly(d); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errTestAnswerUnsafe, dir, err)
	}
	name := filepath.Join(dir, testAnswerFile)
	f, err := openNoReparse(name, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(f) }()
	if err := adminOnly(f); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errTestAnswerUnsafe, name, err)
	}
	buf := make([]byte, maxTestAnswer+1)
	total := 0
	for total < len(buf) {
		var n uint32
		if err := windows.ReadFile(f, buf[total:], &n, nil); err != nil {
			clear(buf)
			return nil, err
		}
		if n == 0 {
			break
		}
		total += int(n)
	}
	pw := bytes.TrimRight(buf[:total], "\r\n")
	switch {
	case total > maxTestAnswer:
		clear(buf)
		return nil, fmt.Errorf("winprompt: the test presence answer %s is longer than %d bytes", name, maxTestAnswer)
	case len(pw) == 0:
		clear(buf)
		return nil, fmt.Errorf("winprompt: the test presence answer %s is empty", name)
	}
	out := bytes.Clone(pw)
	clear(buf)
	return out, nil
}

// openNoReparse opens path for reading its content and security, refusing a
// reparse point, an object of the other kind, and a file with more than one
// name. A directory is opened without delete sharing.
func openNoReparse(path string, dir bool) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	access := uint32(windows.GENERIC_READ | windows.READ_CONTROL)
	share := uint32(windows.FILE_SHARE_READ)
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if dir {
		access = windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL
		share |= windows.FILE_SHARE_WRITE
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return 0, err
	}
	isDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	switch {
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		err = fmt.Errorf("%w: %s is a reparse point", errTestAnswerUnsafe, path)
	case isDir != dir:
		err = fmt.Errorf("%w: %s is not the kind of object expected", errTestAnswerUnsafe, path)
	case !dir && info.NumberOfLinks != 1:
		err = fmt.Errorf("%w: %s has %d names", errTestAnswerUnsafe, path, info.NumberOfLinks)
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

// adminOnly checks that the object h is owned by SYSTEM or Administrators and
// that its access list allows no one else anything. A deny entry narrows
// access, so it is allowed; any other kind of entry is refused.
func adminOnly(h windows.Handle) error {
	sd, err := winsec.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !systemOrAdmins(owner) {
		return fmt.Errorf("owned by %v", owner)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return errors.New("no access list, so everyone has access")
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) //nolint:gosec // G103: the SID starts at SidStart in an access-allowed entry
			if !systemOrAdmins(sid) {
				return fmt.Errorf("allows %v", sid)
			}
		default:
			return fmt.Errorf("has an access entry of type %d", ace.Header.AceType)
		}
	}
	return nil
}

func systemOrAdmins(sid *windows.SID) bool {
	return sid != nil && (sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}
